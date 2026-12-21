package mpcomm

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/smallnest/rpcx/client"
	"github.com/smallnest/rpcx/server"
)

type PartyId uint64

type LocalParty struct {
	ID        PartyId
	Addr      string
	peers     map[PartyId]string
	remoteIDs []PartyId
	ctx       context.Context
	stop      context.CancelFunc

	mu          sync.Mutex
	tasks       map[uint64]*TaskAgent
	idleClients map[string]*client.Client // At most one idle connection per remote address.

	server   *server.Server
	listener net.Listener
	served   chan struct{}
	close    sync.Once
}

func NewLocalParty(id PartyId, peers map[PartyId]string) (*LocalParty, error) {
	if _, ok := peers[id]; !ok {
		return nil, fmt.Errorf("local party %d is missing from the peer list", id)
	}
	addresses := make(map[PartyId]string, len(peers))
	remoteIDs := make([]PartyId, 0, len(peers)-1)
	for peer, address := range peers {
		if host, port, err := net.SplitHostPort(address); err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("invalid TCP address for party %d: %q", peer, address)
		}
		addresses[peer] = address
		if peer != id {
			remoteIDs = append(remoteIDs, peer)
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	return &LocalParty{
		ID: id, Addr: addresses[id], peers: addresses, remoteIDs: remoteIDs,
		ctx: ctx, stop: stop, tasks: make(map[uint64]*TaskAgent), idleClients: make(map[string]*client.Client),
	}, nil
}

// Start binds the listener synchronously so callers can rely on it or see bind failures.
func (lp *LocalParty) Start() error {
	lp.server = server.NewServer()
	// Synchronous replies let receivers safely close the endpoint on return.
	lp.server.AddHandler("RpcNetwork", "PutMsg", lp.putMsg)
	listener, err := net.Listen("tcp", lp.Addr)
	if err != nil {
		return err
	}
	lp.listener = listener
	lp.Addr = listener.Addr().String()
	lp.served = make(chan struct{})
	go func() {
		defer close(lp.served)
		// The listener is already TCP; use only the rpcx protocol, without HTTP gateways.
		lp.server.ServeListener("rpcx", listener)
	}()
	<-lp.server.Started
	return nil
}

func (lp *LocalParty) Close() {
	lp.close.Do(func() {
		lp.stop()
		lp.mu.Lock()
		idle := lp.idleClients
		lp.idleClients = nil
		lp.mu.Unlock()
		for _, conn := range idle {
			conn.Close()
		}
		if lp.listener != nil {
			// Stop accepting before closing connections, so Close can't miss a new connection.
			lp.listener.Close()
			<-lp.served
			lp.server.Close()
		}
	})
}
