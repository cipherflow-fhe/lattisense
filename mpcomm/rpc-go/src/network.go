package mpcomm

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/smallnest/rpcx/client"
	"github.com/smallnest/rpcx/protocol"
	"github.com/smallnest/rpcx/server"
)

// rpcx logs even a clean peer FIN as unexpected EOF unless Client.Close
// runs first. Each mpcomm connection carries only one request at a time.
type peerConn struct {
	net.Conn
	rpc  *client.Client
	idle atomic.Bool
}

func (c *peerConn) ConnCreated(conn net.Conn) (net.Conn, error) {
	c.Conn = conn
	return c, nil
}

func (c *peerConn) ClientBeforeEncode(*protocol.Message) error {
	c.idle.Store(false)
	return nil
}

func (c *peerConn) ClientAfterDecode(msg *protocol.Message) error {
	// Mark the reply before rpcx starts its next read, even if sendPacket
	// hasn't yet returned this client to the idle pool.
	c.idle.Store(msg.MessageType() == protocol.Response)
	return nil
}

func (c *peerConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF && c.idle.Load() {
		c.rpc.Close()
	}
	return n, err
}

type Packet struct {
	TaskID    uint64
	ChannelID uint64
	From      PartyId // Routing label supplied by a trusted peer, not an authenticated identity.
	To        PartyId
	Sequence  uint64
	Remaining time.Duration
	Payload   []byte
}

type Reply struct {
	Accepted bool
}

func (lp *LocalParty) putMsg(ctx *server.Context) error {
	var packet Packet
	if err := ctx.Bind(&packet); err != nil {
		return err
	}
	if packet.To != lp.ID || packet.From == lp.ID || lp.peers[packet.From] == "" || packet.ChannelID>>63 != 0 || packet.Remaining <= 0 {
		return ctx.Write(&Reply{})
	}
	lp.mu.Lock()
	task := lp.tasks[packet.TaskID]
	lp.mu.Unlock()
	if task == nil {
		return ctx.Write(&Reply{})
	}
	ch := task.channel(packet.ChannelID)
	wait, cancel := context.WithTimeout(task.ctx, packet.Remaining)
	defer cancel()
	if !ch.awaitReceive(wait, packet.From, packet.Sequence) {
		return ctx.Write(&Reply{})
	}
	if err := ctx.Write(&Reply{Accepted: true}); err != nil {
		return err
	}
	ch.deliver(&packet)
	return nil
}

func (lp *LocalParty) sendPacket(ctx context.Context, packet Packet) error {
	address := lp.peers[packet.To]
	// A call owns its connection until the reply arrives. Cancelling it must
	// not close a connection used by a different task or channel.
	lp.mu.Lock()
	connection := lp.idleClients[address]
	delete(lp.idleClients, address)
	lp.mu.Unlock()
	defer func() {
		if connection != nil {
			connection.Close()
		}
	}()

	retry := time.NewTicker(25 * time.Millisecond)
	defer retry.Stop()
	deadline, _ := ctx.Deadline()
	for ctx.Err() == nil {
		if connection == nil {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return context.DeadlineExceeded
			}
			option := client.DefaultOption
			option.ConnectTimeout = min(remaining, 100*time.Millisecond)
			candidate := client.NewClient(option)
			candidate.Plugins = client.NewPluginContainer()
			candidate.Plugins.Add(&peerConn{rpc: candidate})
			if candidate.Connect("tcp", address) == nil {
				connection = candidate
			}
		}
		if connection != nil {
			var reply Reply
			request := packet
			request.Remaining = time.Until(deadline)
			call := connection.Go(ctx, "RpcNetwork", "PutMsg", &request, &reply, make(chan *client.Call, 1))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case result := <-call.Done:
				if result.Error != nil {
					connection.Close()
					connection = nil
				} else if reply.Accepted {
					lp.mu.Lock()
					if lp.idleClients != nil && lp.idleClients[address] == nil {
						lp.idleClients[address] = connection
						connection = nil
					}
					lp.mu.Unlock()
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
		}
	}
	return ctx.Err()
}
