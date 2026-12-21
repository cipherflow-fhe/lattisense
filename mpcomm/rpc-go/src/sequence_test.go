package mpcomm

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestIndependentPeerSequences(t *testing.T) {
	peers := loopbackPeers(t, 3)
	var tasks [3]*TaskAgent
	// Party 0 is offline. Traffic in one direction must not consume the reverse sequence.
	for _, id := range []PartyId{1, 2} {
		tasks[id] = openTask(t, startParty(t, id, peers), 1)
	}
	transfer(t, tasks[1], tasks[2], []byte("first"))
	transfer(t, tasks[1], tasks[2], []byte("second"))
	transfer(t, tasks[2], tasks[1], []byte("reverse"))
	tasks[0] = openTask(t, startParty(t, 0, peers), 1)
	transfer(t, tasks[2], tasks[0], []byte("relay"))

	// Each party enters the collective with a different communication history.
	var wg sync.WaitGroup
	for id, task := range tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			messages, err := task.BroadcastAndReceive(0, []byte{byte(id)}, testTimeout)
			if err != nil || len(messages) != 2 {
				t.Errorf("party %d: %v, messages=%v", id, err, messages)
			}
		}()
	}
	wg.Wait()
	// Rows are senders, columns are receivers.
	want := [3][3]uint64{{0, 1, 1}, {1, 0, 3}, {2, 2, 0}}
	for id, task := range tasks {
		ch := task.channel(0)
		for peer := range tasks {
			tx, rx := ch.sendSeq[PartyId(peer)], ch.recvSeq[PartyId(peer)]
			if tx != want[id][peer] || rx != want[peer][id] {
				t.Errorf("party %d peer %d: sent=%d received=%d", id, peer, tx, rx)
			}
		}
	}
}

func TestSequenceMatching(t *testing.T) {
	ch := &taskChannel{
		recvSeq:  map[PartyId]uint64{1: 3},
		pending:  map[PartyId]struct{}{1: {}},
		messages: make(map[PartyId][]byte),
		done:     make(chan struct{}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	if ch.awaitReceive(ctx, 1, 4) {
		t.Fatal("accepted a future sequence")
	}
	if !ch.awaitReceive(ctx, 1, 2) {
		t.Fatal("rejected a duplicate of an acknowledged message")
	}
	ch.deliver(&Packet{From: 1, Sequence: 2})
	if len(ch.messages) != 0 {
		t.Fatal("old sequence consumed a pending receive")
	}
	// A failed ACK write does not deliver or consume the sequence.
	if !ch.awaitReceive(ctx, 1, 3) || !ch.awaitReceive(ctx, 1, 3) {
		t.Fatal("could not retry an unacknowledged message")
	}
	ch.deliver(&Packet{From: 1, Sequence: 3, Payload: []byte("first")})
	ch.deliver(&Packet{From: 1, Sequence: 3, Payload: []byte("duplicate")})
	if ch.recvSeq[1] != 4 || string(ch.messages[1]) != "first" {
		t.Fatal("duplicate delivery changed the result or sequence")
	}
}

func TestDuplicatePacketAfterLostReply(t *testing.T) {
	peers := loopbackPeers(t, 2)
	sender := openTask(t, startParty(t, 0, peers), 1)
	receiver := openTask(t, startParty(t, 1, peers), 1)
	transfer(t, sender, receiver, []byte("first"))
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	packet := Packet{TaskID: 1, From: 0, To: 1, Sequence: 0, Payload: []byte("first")}
	if err := sender.party.sendPacket(ctx, packet); err != nil {
		t.Fatalf("retry was not acknowledged: %v", err)
	}
	transfer(t, sender, receiver, []byte("second"))
}

func TestTaskAndChannelIsolation(t *testing.T) {
	peers := loopbackPeers(t, 2)
	left, right := startParty(t, 0, peers), startParty(t, 1, peers)
	var wg sync.WaitGroup
	for _, id := range []uint64{1, 2} {
		sender, receiver := openTask(t, left, id), openTask(t, right, id)
		for _, channelID := range []uint64{7, 9} {
			wg.Add(2)
			go func() {
				defer wg.Done()
				for i := byte(0); i < 2; i++ {
					payload := []byte{byte(id), byte(channelID), i}
					if err := sender.Send(channelID, []PartyId{1}, payload, testTimeout); err != nil {
						t.Errorf("send %v: %v", payload, err)
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				for i := byte(0); i < 2; i++ {
					want := []byte{byte(id), byte(channelID), i}
					messages, err := receiver.Receive(channelID, []PartyId{0}, testTimeout)
					if err != nil || !bytes.Equal(messages[0], want) {
						t.Errorf("receive %v: got %v, err=%v", want, messages[0], err)
						return
					}
				}
			}()
		}
	}
	wg.Wait()
}

func TestConcurrentSameChannel(t *testing.T) {
	peers := loopbackPeers(t, 2)
	sender := openTask(t, startParty(t, 0, peers), 1)
	receiver := openTask(t, startParty(t, 1, peers), 1)
	pending := pendingReceive(t, receiver, 7)
	if _, err := receiver.ReceiveFromAll(7, testTimeout); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected immediate rejection of overlapping receive, got %v", err)
	}
	if err := sender.Send(7, []PartyId{1}, nil, testTimeout); err != nil {
		t.Fatal(err)
	}
	if err := <-pending; err != nil {
		t.Fatalf("first receive failed: %v", err)
	}
}

func TestFailedChannelIsolation(t *testing.T) {
	peers := loopbackPeers(t, 2)
	sender := openTask(t, startParty(t, 0, peers), 1)
	receiver := openTask(t, startParty(t, 1, peers), 1)
	if _, err := receiver.ReceiveFromAll(7, 50*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected receive timeout, got %v", err)
	}
	if _, err := receiver.ReceiveFromAll(7, testTimeout); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("failed channel should reject a retry, got %v", err)
	}
	if receiver.channel(7).recvSeq[0] != 0 {
		t.Fatal("timeout advanced the receive sequence")
	}
	transfer(t, sender, receiver, []byte("unaffected channel"))
}

func TestSinglePartyAndEmptyList(t *testing.T) {
	task := openTask(t, startParty(t, 0, loopbackPeers(t, 1)), 1)
	if messages, err := task.Receive(0, nil, testTimeout); err != nil || len(messages) != 0 {
		t.Fatalf("empty receive: messages=%v err=%v", messages, err)
	}
	if err := task.Send(0, nil, nil, testTimeout); err != nil {
		t.Fatal(err)
	}
	if err := task.Broadcast(0, nil, testTimeout); err != nil {
		t.Fatal(err)
	}
	messages, err := task.BroadcastAndReceive(0, nil, testTimeout)
	if err != nil || len(messages) != 0 {
		t.Fatalf("single party: messages=%v err=%v", messages, err)
	}
}
