package mpcomm

import (
	"context"
	"time"

	"github.com/smallnest/rpcx/client"
)

type Packet struct {
	PartyId // Routing label supplied by a trusted peer, not an authenticated identity.
	TaskInstanceInfo
	To      PartyId
	Round   uint64
	Payload []byte
}

type Reply struct {
	Accepted bool
}

type RpcNetwork struct {
	party *LocalParty
}

func (network *RpcNetwork) PutMsg(ctx context.Context, packet *Packet, reply *Reply) error {
	if packet == nil || packet.PartyId == network.party.ID || network.party.peers[packet.PartyId] == "" {
		return nil
	}

	network.party.mu.Lock()
	task := network.party.tasks[packet.TaskInstanceInfo]
	network.party.mu.Unlock()
	if task != nil {
		reply.Accepted = task.receive(ctx, packet)
	}
	// An early packet is retried by its sender rather than blocking other RPCs.
	return nil
}

func sendPacket(ctx context.Context, address string, packet *Packet) error {
	var connection *client.Client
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
			if candidate.Connect("tcp", address) == nil {
				connection = candidate
			}
		}
		if connection != nil {
			var reply Reply
			call := connection.Go(ctx, "RpcNetwork", "PutMsg", packet, &reply, make(chan *client.Call, 1))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case result := <-call.Done:
				if result.Error != nil {
					connection.Close()
					connection = nil
				} else if reply.Accepted {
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
