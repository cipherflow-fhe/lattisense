package main

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	mpcomm "mpcomm/src"
)

func main() {
	partyID := flag.Uint64("p", 0, "local party ID")
	peers := make(map[mpcomm.PartyId]string)
	flag.Func("peer", `party address "ID=HOST:PORT" (repeat for all parties, including this one)`, func(value string) error {
		id, address, ok := strings.Cut(value, "=")
		if !ok {
			return fmt.Errorf("expected ID=HOST:PORT")
		}
		parsed, err := strconv.ParseUint(id, 10, 64)
		if err != nil {
			return err
		}
		peer := mpcomm.PartyId(parsed)
		if _, exists := peers[peer]; exists {
			return fmt.Errorf("duplicate party ID %d", peer)
		}
		peers[peer] = address
		return nil
	})
	flag.Parse()

	party, err := mpcomm.NewLocalParty(mpcomm.PartyId(*partyID), peers)
	if err != nil {
		log.Fatal(err)
	}
	defer party.Close()
	if err := party.Start(); err != nil {
		log.Fatal(err)
	}

	task, err := party.NewTaskAgent(mpcomm.TaskInstanceInfo{})
	if err != nil {
		log.Fatal(err)
	}
	defer task.Close()
	messages, err := task.BroadcastAndReceive(0, []byte("test middleware"), 10*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	for id, payload := range messages {
		log.Infof("recv from %d: %s", id, payload)
	}
}
