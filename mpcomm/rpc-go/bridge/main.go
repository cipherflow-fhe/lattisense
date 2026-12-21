package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    uint64_t id;
    const char *address;
} MpCommPeer;

typedef struct {
    uint64_t party;
    uint8_t *data;
    size_t size;
} MpCommMessage;

typedef struct {
    MpCommMessage *data;
    size_t size;
} MpCommMessages;

// Inputs are borrowed for the call and copied before any Go code retains them.
// A returned error string (NULL on success) is owned by the caller and must be
// passed to MpCommFreeError. A successful receive operation returns C-owned messages
// and payloads, freed together by MpCommFreeMessages. No Go pointers cross the ABI.
*/
import "C"

import (
	"math"
	"runtime/cgo"
	"time"
	"unsafe"

	mpcomm "mpcomm/src"
)

func timeoutDuration(timeoutMs C.int64_t) (time.Duration, *C.char) {
	if timeoutMs <= 0 || int64(timeoutMs) > math.MaxInt64/int64(time.Millisecond) {
		return 0, C.CString("mpcomm operation timeout is out of range")
	}
	return time.Duration(timeoutMs) * time.Millisecond, nil
}

func taskAgent(task C.uintptr_t) *mpcomm.TaskAgent {
	return cgo.Handle(task).Value().(*mpcomm.TaskAgent)
}

func copyPayload(data *C.uint8_t, size C.size_t) []byte {
	return append([]byte(nil), unsafe.Slice((*byte)(data), int(size))...)
}

func copyPartyIDs(data *C.uint64_t, count C.size_t) []mpcomm.PartyId {
	ids := make([]mpcomm.PartyId, int(count))
	for i, id := range unsafe.Slice(data, int(count)) {
		ids[i] = mpcomm.PartyId(id)
	}
	return ids
}

func copyMessages(messages map[mpcomm.PartyId][]byte, result *C.MpCommMessages) {
	if len(messages) == 0 {
		return
	}
	result.size = C.size_t(len(messages))
	result.data = (*C.MpCommMessage)(C.calloc(result.size, C.sizeof_MpCommMessage))
	entries := unsafe.Slice(result.data, len(messages))
	i := 0
	for party, payload := range messages {
		entry := &entries[i]
		*entry = C.MpCommMessage{party: C.uint64_t(party), size: C.size_t(len(payload))}
		if len(payload) != 0 {
			entry.data = (*C.uint8_t)(C.CBytes(payload))
		}
		i++
	}
}

//export MpCommOpenEndpoint
func MpCommOpenEndpoint(id C.uint64_t, peers *C.MpCommPeer, size C.size_t, result *C.uintptr_t) *C.char {
	addresses := make(map[mpcomm.PartyId]string, int(size))
	for _, peer := range unsafe.Slice(peers, int(size)) {
		addresses[mpcomm.PartyId(peer.id)] = C.GoString(peer.address)
	}
	party, err := mpcomm.NewLocalParty(mpcomm.PartyId(id), addresses)
	if err != nil {
		return C.CString(err.Error())
	}
	if err := party.Start(); err != nil {
		party.Close()
		return C.CString(err.Error())
	}
	*result = C.uintptr_t(cgo.NewHandle(party))
	return nil
}

//export MpCommCloseEndpoint
func MpCommCloseEndpoint(endpoint C.uintptr_t) {
	handle := cgo.Handle(endpoint)
	handle.Value().(*mpcomm.LocalParty).Close()
	handle.Delete()
}

//export MpCommOpenTask
func MpCommOpenTask(endpoint C.uintptr_t, id C.uint64_t, result *C.uintptr_t) *C.char {
	party := cgo.Handle(endpoint).Value().(*mpcomm.LocalParty)
	task, err := party.OpenTask(uint64(id))
	if err != nil {
		return C.CString(err.Error())
	}
	*result = C.uintptr_t(cgo.NewHandle(task))
	return nil
}

//export MpCommCloseTask
func MpCommCloseTask(task C.uintptr_t) {
	taskAgent(task).Close()
	cgo.Handle(task).Delete()
}

//export MpCommBroadcastAndReceive
func MpCommBroadcastAndReceive(task C.uintptr_t, channelID C.uint64_t, data *C.uint8_t, size C.size_t,
	timeoutMs C.int64_t, result *C.MpCommMessages) *C.char {
	*result = C.MpCommMessages{}
	timeout, timeoutError := timeoutDuration(timeoutMs)
	if timeoutError != nil {
		return timeoutError
	}
	messages, err := taskAgent(task).BroadcastAndReceive(uint64(channelID), copyPayload(data, size), timeout)
	if err != nil {
		return C.CString(err.Error())
	}
	copyMessages(messages, result)
	return nil
}

//export MpCommSend
func MpCommSend(task C.uintptr_t, channelID C.uint64_t, recipients *C.uint64_t, count C.size_t,
	data *C.uint8_t, size C.size_t, timeoutMs C.int64_t) *C.char {
	timeout, timeoutError := timeoutDuration(timeoutMs)
	if timeoutError != nil {
		return timeoutError
	}
	ids := copyPartyIDs(recipients, count)
	if err := taskAgent(task).Send(uint64(channelID), ids, copyPayload(data, size), timeout); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export MpCommBroadcast
func MpCommBroadcast(task C.uintptr_t, channelID C.uint64_t, data *C.uint8_t, size C.size_t,
	timeoutMs C.int64_t) *C.char {
	timeout, timeoutError := timeoutDuration(timeoutMs)
	if timeoutError != nil {
		return timeoutError
	}
	if err := taskAgent(task).Broadcast(uint64(channelID), copyPayload(data, size), timeout); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export MpCommReceive
func MpCommReceive(task C.uintptr_t, channelID C.uint64_t, senders *C.uint64_t, count C.size_t,
	timeoutMs C.int64_t, result *C.MpCommMessages) *C.char {
	*result = C.MpCommMessages{}
	timeout, timeoutError := timeoutDuration(timeoutMs)
	if timeoutError != nil {
		return timeoutError
	}
	messages, err := taskAgent(task).Receive(uint64(channelID), copyPartyIDs(senders, count), timeout)
	if err != nil {
		return C.CString(err.Error())
	}
	copyMessages(messages, result)
	return nil
}

//export MpCommReceiveFromAll
func MpCommReceiveFromAll(task C.uintptr_t, channelID C.uint64_t, timeoutMs C.int64_t,
	result *C.MpCommMessages) *C.char {
	*result = C.MpCommMessages{}
	timeout, timeoutError := timeoutDuration(timeoutMs)
	if timeoutError != nil {
		return timeoutError
	}
	messages, err := taskAgent(task).ReceiveFromAll(uint64(channelID), timeout)
	if err != nil {
		return C.CString(err.Error())
	}
	copyMessages(messages, result)
	return nil
}

//export MpCommFreeMessages
func MpCommFreeMessages(messages *C.MpCommMessages) {
	for _, entry := range unsafe.Slice(messages.data, int(messages.size)) {
		C.free(unsafe.Pointer(entry.data))
	}
	C.free(unsafe.Pointer(messages.data))
}

//export MpCommFreeError
func MpCommFreeError(err *C.char) {
	C.free(unsafe.Pointer(err))
}

func main() {}
