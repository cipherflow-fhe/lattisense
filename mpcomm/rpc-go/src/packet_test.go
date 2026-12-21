package mpcomm

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/smallnest/rpcx/client"
	"github.com/smallnest/rpcx/protocol"
)

const testTimeout = 3 * time.Second

func loopbackPeers(t *testing.T, count int) map[PartyId]string {
	t.Helper()
	peers := make(map[PartyId]string, count)
	for i := 0; i < count; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		peers[PartyId(i)] = listener.Addr().String()
	}
	return peers
}

func startParty(t *testing.T, id PartyId, peers map[PartyId]string) *LocalParty {
	t.Helper()
	party, err := NewLocalParty(id, peers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(party.Close)
	if err := party.Start(); err != nil {
		t.Fatal(err)
	}
	return party
}

func openTask(t *testing.T, party *LocalParty, id uint64) *TaskAgent {
	t.Helper()
	task, err := party.OpenTask(id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(task.Close)
	return task
}

func transfer(t *testing.T, sender, receiver *TaskAgent, payload []byte) {
	t.Helper()
	sent := make(chan error, 1)
	go func() { sent <- sender.Send(0, []PartyId{receiver.party.ID}, payload, testTimeout) }()
	messages, err := receiver.Receive(0, []PartyId{sender.party.ID}, testTimeout)
	if sendErr := <-sent; sendErr != nil || err != nil {
		t.Fatalf("send=%v receive=%v", sendErr, err)
	}
	if got, ok := messages[sender.party.ID]; !ok || len(messages) != 1 || !bytes.Equal(got, payload) {
		t.Fatalf("wrong payload from party %d: got %d bytes, want %d", sender.party.ID, len(got), len(payload))
	}
}

func TestDelayedReceiver(t *testing.T) {
	peers := loopbackPeers(t, 2)
	sender := openTask(t, startParty(t, 0, peers), 1)
	receiver := openTask(t, startParty(t, 1, peers), 1)
	payload := bytes.Repeat([]byte{0, 0xff}, 1<<19)
	sent := make(chan error, 1)
	go func() { sent <- sender.Send(0, []PartyId{1}, payload, testTimeout) }()

	// Wait for the incoming RPC to actually park before posting the receive.
	ch := receiver.channel(0)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		ch.mu.Lock()
		waiting := ch.posted != nil
		ch.mu.Unlock()
		if waiting {
			break
		}
		select {
		case err := <-sent:
			t.Fatalf("send completed before receive: %v", err)
		case <-tick.C:
		}
	}
	messages, err := receiver.Receive(0, []PartyId{0}, testTimeout)
	if sendErr := <-sent; sendErr != nil || err != nil || !bytes.Equal(messages[0], payload) {
		t.Fatalf("delayed transfer: send=%v receive=%v bytes=%d", sendErr, err, len(messages[0]))
	}
}

func TestBroadcastAndReceive(t *testing.T) {
	peers := loopbackPeers(t, 3)
	var wg sync.WaitGroup
	for id := range peers {
		task := openTask(t, startParty(t, id, peers), 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := byte(0); i < 2; i++ {
				messages, err := task.BroadcastAndReceive(0, []byte{byte(id), i}, testTimeout)
				if err != nil || len(messages) != len(peers)-1 {
					t.Errorf("party %d: messages=%v err=%v", id, messages, err)
					return
				}
				for peer, payload := range messages {
					if peer == id || !bytes.Equal(payload, []byte{byte(peer), i}) {
						t.Errorf("party %d: unexpected message from %d: %v", id, peer, payload)
					}
				}
			}
		}()
	}
	wg.Wait()
}

func TestImmediateCloseAfterGather(t *testing.T) {
	peers := loopbackPeers(t, 3)
	var wg sync.WaitGroup
	for id := range peers {
		party := startParty(t, id, peers)
		task := openTask(t, party, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Teardown must not interrupt the final ACK to another party.
			defer party.Close()
			defer task.Close()
			if id == 1 {
				messages, err := task.ReceiveFromAll(0, testTimeout)
				if err != nil || len(messages) != 2 || !bytes.Equal(messages[0], []byte{0}) || !bytes.Equal(messages[2], []byte{2}) {
					t.Errorf("gather: messages=%v err=%v", messages, err)
				}
			} else if err := task.Send(0, []PartyId{1}, []byte{byte(id)}, testTimeout); err != nil {
				t.Errorf("party %d send: %v", id, err)
			}
		}()
	}
	wg.Wait()
}

func TestConnectionReuseAndRecovery(t *testing.T) {
	peers := loopbackPeers(t, 2)
	sender := openTask(t, startParty(t, 0, peers), 1)
	receiver := openTask(t, startParty(t, 1, peers), 1)
	server := receiver.party.server
	transfer(t, sender, receiver, []byte("first"))
	first := server.ActiveClientConn()
	if len(first) != 1 {
		t.Fatalf("expected one TCP connection, got %d", len(first))
	}
	transfer(t, sender, receiver, []byte("reused"))
	if active := server.ActiveClientConn(); len(active) != 1 || active[0] != first[0] {
		t.Fatal("second transfer did not reuse the first TCP connection")
	}
	if err := first[0].Close(); err != nil {
		t.Fatal(err)
	}
	transfer(t, sender, receiver, []byte("reconnected"))
}

func TestPeerEOFBetweenCalls(t *testing.T) {
	for _, pending := range []bool{false, true} {
		local, remote := net.Pipe()
		defer local.Close()
		rpc := client.NewClient(client.DefaultOption)
		conn := &peerConn{Conn: local, rpc: rpc}
		rpc.Conn = conn
		response := protocol.NewMessage()
		response.SetMessageType(protocol.Response)
		conn.ClientAfterDecode(response)
		if pending {
			conn.ClientBeforeEncode(protocol.NewMessage())
		}
		remote.Close()
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("pending=%v: expected EOF, got %v", pending, err)
		}
		if rpc.IsClosing() == pending {
			t.Fatalf("pending=%v: only idle EOF should initiate client shutdown", pending)
		}
	}
}

func TestMissingPeer(t *testing.T) {
	task := openTask(t, startParty(t, 0, loopbackPeers(t, 2)), 1)
	if err := task.Send(0, []PartyId{1}, nil, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("missing peer: expected deadline exceeded, got %v", err)
	}
}

// The notification is closed by exchange after the receive is registered.
func pendingReceive(t *testing.T, task *TaskAgent, channelID uint64) <-chan error {
	t.Helper()
	ch := task.channel(channelID)
	posted := make(chan struct{})
	ch.mu.Lock()
	ch.posted = posted
	ch.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		_, err := task.ReceiveFromAll(channelID, testTimeout)
		result <- err
	}()
	select {
	case <-posted:
	case <-time.After(testTimeout):
		t.Fatal("receive was not registered")
	}
	return result
}

func TestEndpointCloseCancelsReceive(t *testing.T) {
	party := startParty(t, 0, loopbackPeers(t, 2))
	task := openTask(t, party, 1)
	result := pendingReceive(t, task, 0)
	party.Close()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("closing endpoint: expected cancellation, got %v", err)
	}
}
