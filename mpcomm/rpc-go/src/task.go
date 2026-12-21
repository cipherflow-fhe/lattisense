package mpcomm

import (
	"context"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type TaskAgent struct {
	party *LocalParty
	id    uint64
	ctx   context.Context
	stop  context.CancelFunc

	mu       sync.Mutex
	channels map[uint64]*taskChannel
}

type taskChannel struct {
	mu      sync.Mutex
	busy    bool
	failed  bool
	sendSeq map[PartyId]uint64
	recvSeq map[PartyId]uint64

	// An early incoming RPC waits for a matching receive, not for a global round.
	posted   chan struct{}
	pending  map[PartyId]struct{}
	messages map[PartyId][]byte
	done     chan struct{}
}

func (lp *LocalParty) OpenTask(id uint64) (*TaskAgent, error) {
	lp.mu.Lock()
	defer lp.mu.Unlock()
	if err := lp.ctx.Err(); err != nil {
		return nil, err
	}
	if lp.tasks[id] != nil {
		return nil, fmt.Errorf("task %d is already registered", id)
	}
	ctx, stop := context.WithCancel(lp.ctx)
	task := &TaskAgent{party: lp, id: id, ctx: ctx, stop: stop, channels: make(map[uint64]*taskChannel)}
	lp.tasks[id] = task
	return task, nil
}

func (task *TaskAgent) Close() {
	task.stop()
	task.party.mu.Lock()
	defer task.party.mu.Unlock()
	if task.party.tasks[task.id] == task {
		delete(task.party.tasks, task.id)
	}
}

func (task *TaskAgent) channel(channelID uint64) *taskChannel {
	task.mu.Lock()
	defer task.mu.Unlock()
	ch := task.channels[channelID]
	if ch == nil {
		ch = &taskChannel{sendSeq: make(map[PartyId]uint64), recvSeq: make(map[PartyId]uint64)}
		task.channels[channelID] = ch
	}
	return ch
}

func (ch *taskChannel) notifyReceivers() {
	if ch.posted != nil {
		close(ch.posted)
		ch.posted = nil
	}
}

// A retry of a delivered sequence only needs another ACK. A future sequence
// cannot fill the slot reserved for the next message from this sender.
func (ch *taskChannel) awaitReceive(ctx context.Context, from PartyId, seq uint64) bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	for !ch.failed && ctx.Err() == nil {
		next := ch.recvSeq[from]
		if seq != next {
			return seq < next
		}
		if _, ok := ch.pending[from]; ok {
			return true
		}
		if ch.posted == nil {
			ch.posted = make(chan struct{})
		}
		posted := ch.posted
		ch.mu.Unlock()
		select {
		case <-posted:
		case <-ctx.Done():
		}
		ch.mu.Lock()
	}
	return false
}

// Publish only after the ACK is written: the caller may immediately close
// its endpoint on return. A failed write leaves the same sequence available.
func (ch *taskChannel) deliver(packet *Packet) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	from := packet.From
	if _, ok := ch.pending[from]; !ok || packet.Sequence != ch.recvSeq[from] {
		return
	}
	ch.messages[from] = packet.Payload
	ch.recvSeq[from]++
	delete(ch.pending, from)
	if len(ch.pending) == 0 {
		close(ch.done)
	}
}

func (task *TaskAgent) validatePeerSet(ids []PartyId) (map[PartyId]struct{}, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	set := make(map[PartyId]struct{}, len(ids))
	for _, id := range ids {
		if id == task.party.ID {
			return nil, fmt.Errorf("task %d: local party %d cannot be a remote participant", task.id, id)
		}
		if _, exists := task.party.peers[id]; !exists {
			return nil, fmt.Errorf("task %d: party %d is not in the peer list", task.id, id)
		}
		if _, duplicate := set[id]; duplicate {
			return nil, fmt.Errorf("task %d: party %d is listed more than once", task.id, id)
		}
		set[id] = struct{}{}
	}
	return set, nil
}

func (task *TaskAgent) BroadcastAndReceive(channelID uint64, payload []byte, timeout time.Duration) (map[PartyId][]byte, error) {
	return task.exchange(channelID, task.party.remoteIDs, task.party.remoteIDs, payload, timeout)
}

func (task *TaskAgent) Send(channelID uint64, recipients []PartyId, payload []byte, timeout time.Duration) error {
	if len(recipients) == 0 {
		return nil
	}
	if _, err := task.validatePeerSet(recipients); err != nil {
		return err
	}
	_, err := task.exchange(channelID, recipients, nil, payload, timeout)
	return err
}

func (task *TaskAgent) Broadcast(channelID uint64, payload []byte, timeout time.Duration) error {
	_, err := task.exchange(channelID, task.party.remoteIDs, nil, payload, timeout)
	return err
}

func (task *TaskAgent) Receive(channelID uint64, senders []PartyId, timeout time.Duration) (map[PartyId][]byte, error) {
	if len(senders) == 0 {
		return nil, nil
	}
	return task.exchange(channelID, nil, senders, nil, timeout)
}

func (task *TaskAgent) ReceiveFromAll(channelID uint64, timeout time.Duration) (map[PartyId][]byte, error) {
	return task.exchange(channelID, nil, task.party.remoteIDs, nil, timeout)
}

func (task *TaskAgent) exchange(channelID uint64, recipients, senders []PartyId, payload []byte, timeout time.Duration) (map[PartyId][]byte, error) {
	if channelID>>63 != 0 {
		return nil, fmt.Errorf("communication channel ID is reserved")
	}
	if err := task.ctx.Err(); err != nil {
		return nil, err
	}
	pending, err := task.validatePeerSet(senders)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(task.ctx, timeout)
	defer cancel()
	ch := task.channel(channelID)
	ch.mu.Lock()
	if ch.failed {
		ch.mu.Unlock()
		return nil, fmt.Errorf("task %d channel %d: channel has failed", task.id, channelID)
	}
	if ch.busy {
		ch.mu.Unlock()
		return nil, fmt.Errorf("task %d channel %d: concurrent operation on the same channel", task.id, channelID)
	}
	ch.busy = true
	// Post all receives before sending, including in an all-party exchange.
	if len(senders) != 0 {
		ch.pending = pending
		ch.messages = make(map[PartyId][]byte, len(senders))
		ch.done = make(chan struct{})
		ch.notifyReceivers()
	}
	ch.mu.Unlock()

	// Only the active local call accesses sendSeq. Incoming RPCs use recvSeq.
	if len(recipients) != 0 {
		sends, sendCtx := errgroup.WithContext(ctx)
		for _, id := range recipients {
			sends.Go(func() error {
				packet := Packet{TaskID: task.id, ChannelID: channelID, From: task.party.ID, To: id,
					Sequence: ch.sendSeq[id], Payload: payload}
				if err := task.party.sendPacket(sendCtx, packet); err != nil {
					return fmt.Errorf("send to party %d: %w", id, err)
				}
				return nil
			})
		}
		err = sends.Wait()
	}
	if err == nil && len(senders) != 0 {
		select {
		case <-ch.done:
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	messages := ch.messages
	ch.pending, ch.messages, ch.done = nil, nil, nil
	ch.busy = false
	if err != nil {
		ch.failed = true
		ch.notifyReceivers()
		return nil, fmt.Errorf("task %d channel %d: %w", task.id, channelID, err)
	}
	for _, id := range recipients {
		ch.sendSeq[id]++
	}
	return messages, nil
}
