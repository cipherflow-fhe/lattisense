package mpcomm

import (
	"context"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type TaskInstanceInfo struct {
	TaskInstanceId uint64
	ParamId        int
	ThreadId       uint64
}

type roundState struct {
	round    uint64
	ctx      context.Context
	expected map[PartyId]struct{}
	received map[PartyId][]byte
	ready    chan struct{}
	active   bool
}

type TaskAgent struct {
	party *LocalParty
	info  TaskInstanceInfo
	ctx   context.Context
	stop  context.CancelFunc

	mu    sync.Mutex
	state *roundState
}

func (lp *LocalParty) NewTaskAgent(info TaskInstanceInfo) (*TaskAgent, error) {
	lp.mu.Lock()
	defer lp.mu.Unlock()
	if err := lp.ctx.Err(); err != nil {
		return nil, fmt.Errorf("party %d is closed: %w", lp.ID, err)
	}
	if _, exists := lp.tasks[info]; exists {
		return nil, fmt.Errorf("task %d is already registered", info.TaskInstanceId)
	}
	ctx, stop := context.WithCancel(lp.ctx)
	task := &TaskAgent{party: lp, info: info, ctx: ctx, stop: stop}
	lp.tasks[info] = task
	return task, nil
}

func (task *TaskAgent) Close() {
	task.stop()
	task.party.mu.Lock()
	defer task.party.mu.Unlock()
	if task.party.tasks[task.info] == task {
		delete(task.party.tasks, task.info)
	}
}

func (task *TaskAgent) receive(ctx context.Context, packet *Packet) bool {
	task.mu.Lock()
	state := task.state
	if task.ctx.Err() != nil || state == nil || packet.To != task.party.ID || packet.Round != state.round {
		task.mu.Unlock()
		return false
	}
	if _, expected := state.expected[packet.PartyId]; !expected {
		task.mu.Unlock()
		return false
	}
	if state.received == nil {
		select {
		case <-state.ready:
			task.mu.Unlock()
			return true
		default:
			task.mu.Unlock()
			return false
		}
	}
	if _, exists := state.received[packet.PartyId]; !exists {
		state.received[packet.PartyId] = packet.Payload
		if len(state.received) == len(state.expected) {
			close(state.ready)
		}
	}
	task.mu.Unlock()

	select {
	case <-state.ready:
		return true
	case <-ctx.Done():
	case <-state.ctx.Done():
	}
	select {
	case <-state.ready:
		return true
	default:
		return false
	}
}

func (task *TaskAgent) peerIDs() []PartyId {
	peers := make([]PartyId, 0, len(task.party.peers)-1)
	for id := range task.party.peers {
		if id != task.party.ID {
			peers = append(peers, id)
		}
	}
	return peers
}

func (task *TaskAgent) validatePeerSet(parties []PartyId) (map[PartyId]struct{}, error) {
	set := make(map[PartyId]struct{}, len(parties))
	for _, id := range parties {
		if id == task.party.ID {
			return nil, fmt.Errorf("task %d: local party %d cannot be a remote participant", task.info.TaskInstanceId, id)
		}
		if _, exists := task.party.peers[id]; !exists {
			return nil, fmt.Errorf("task %d: party %d is not in the peer list", task.info.TaskInstanceId, id)
		}
		if _, duplicate := set[id]; duplicate {
			return nil, fmt.Errorf("task %d: party %d is listed more than once", task.info.TaskInstanceId, id)
		}
		set[id] = struct{}{}
	}
	return set, nil
}

func (task *TaskAgent) runRound(round uint64,
	payload []byte,
	recipients []PartyId,
	senders []PartyId,
	timeout time.Duration) (map[PartyId][]byte, error) {
	recipientSet, err := task.validatePeerSet(recipients)
	if err != nil {
		return nil, err
	}
	expected, err := task.validatePeerSet(senders)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(task.ctx, timeout)
	defer cancel()

	task.mu.Lock()
	if task.state != nil && (task.state.active || round <= task.state.round) {
		task.mu.Unlock()
		return nil, fmt.Errorf("task %d: round %d must follow the previous communication round", task.info.TaskInstanceId, round)
	}
	state := &roundState{
		round: round, ctx: ctx, expected: expected, received: make(map[PartyId][]byte), ready: make(chan struct{}), active: true,
	}
	if len(expected) == 0 {
		close(state.ready)
	}
	task.state = state
	task.mu.Unlock()
	defer func() {
		task.mu.Lock()
		state.active = false
		state.received = nil
		task.mu.Unlock()
	}()

	sends, sendCtx := errgroup.WithContext(ctx)
	for id := range recipientSet {
		id := id
		addr := task.party.peers[id]
		packet := Packet{PartyId: task.party.ID, TaskInstanceInfo: task.info, To: id, Round: round, Payload: payload}
		sends.Go(func() error {
			if err := sendPacket(sendCtx, addr, &packet); err != nil {
				return fmt.Errorf("send to party %d: %w", id, err)
			}
			return nil
		})
	}
	if err := sends.Wait(); err != nil {
		return nil, fmt.Errorf("task %d round %d: %w", task.info.TaskInstanceId, round, err)
	}
	select {
	case <-state.ready:
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("task %d round %d: %w", task.info.TaskInstanceId, round, err)
	}
	return state.received, nil
}

// BroadcastAndReceive broadcasts payload and returns each remote party's message.
func (task *TaskAgent) BroadcastAndReceive(round uint64, payload []byte, timeout time.Duration) (map[PartyId][]byte, error) {
	peers := task.peerIDs()
	return task.runRound(round, payload, peers, peers, timeout)
}

func (task *TaskAgent) Send(round uint64, recipients []PartyId, payload []byte, timeout time.Duration) error {
	_, err := task.runRound(round, payload, recipients, nil, timeout)
	return err
}

func (task *TaskAgent) Broadcast(round uint64, payload []byte, timeout time.Duration) error {
	return task.Send(round, task.peerIDs(), payload, timeout)
}

func (task *TaskAgent) Receive(round uint64, senders []PartyId, timeout time.Duration) (map[PartyId][]byte, error) {
	return task.runRound(round, nil, nil, senders, timeout)
}

func (task *TaskAgent) ReceiveFromAll(round uint64, timeout time.Duration) (map[PartyId][]byte, error) {
	return task.Receive(round, task.peerIDs(), timeout)
}
