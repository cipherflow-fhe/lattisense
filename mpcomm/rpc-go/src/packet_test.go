package mpcomm_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	mpcomm "mpcomm/src"
)

func loopbackPeers(t *testing.T, count int) map[mpcomm.PartyId]string {
	t.Helper()
	peers := make(map[mpcomm.PartyId]string, count)
	for i := 0; i < count; i++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		peers[mpcomm.PartyId(i)] = listener.Addr().String()
	}
	return peers
}

func startParty(t *testing.T, id mpcomm.PartyId, peers map[mpcomm.PartyId]string) *mpcomm.LocalParty {
	t.Helper()
	party, err := mpcomm.NewLocalParty(id, peers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(party.Close)
	if err := party.Start(); err != nil {
		t.Fatal(err)
	}
	return party
}

func TestBroadcastAndReceive(t *testing.T) {
	const numParties = 3
	peers := loopbackPeers(t, numParties)
	task := mpcomm.TaskInstanceInfo{TaskInstanceId: 1}
	var wg sync.WaitGroup
	for id := range peers {
		party := startParty(t, id, peers)
		agent, err := party.NewTaskAgent(task)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(agent.Close)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := uint64(0); round < 2; round++ {
				payload := []byte(fmt.Sprintf("message from %d in round %d", id, round))
				messages, err := agent.BroadcastAndReceive(round, payload, 5*time.Second)
				if err != nil {
					t.Errorf("party %d: %v", id, err)
					return
				}
				if len(messages) != numParties-1 {
					t.Errorf("party %d received %d messages", id, len(messages))
				}
				for peer := range peers {
					if peer == id {
						if _, exists := messages[peer]; exists {
							t.Errorf("party %d received its own message", id)
						}
						continue
					}
					if got, want := string(messages[peer]), fmt.Sprintf("message from %d in round %d", peer, round); got != want {
						t.Errorf("party %d: got %q, want %q", id, got, want)
					}
				}
			}
		}()
	}
	wg.Wait()
}

func TestMissingPeer(t *testing.T) {
	party := startParty(t, 0, loopbackPeers(t, 2))
	agent, err := party.NewTaskAgent(mpcomm.TaskInstanceInfo{TaskInstanceId: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	if _, err := agent.BroadcastAndReceive(0, nil, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}
