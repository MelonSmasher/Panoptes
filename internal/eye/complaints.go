package eye

import (
	"log/slog"
	"strings"
	"sync"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// complaints logs what goes wrong in runs. Most things go wrong again and again, every few
// minutes, for as long as nobody puts them right. So each is logged once, and once more when
// it's over.
type complaints struct {
	log *slog.Logger

	mu   sync.Mutex
	told map[string]string // the kinds of errors in the last run of each job that had any
}

// hear takes in how a run went.
func (c *complaints) hear(h *envelopev1.SnapshotHeader) {
	var messages, kinds []string
	for _, e := range h.GetErrors() {
		switch code := e.GetCode(); {
		case code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED:
			return // because of a new config, or the end; that says nothing about the job
		case code == unsupported && h.GetComplete(): // some devices just don't have a table
		default:
			messages, kinds = append(messages, e.GetMessage()), append(kinds, code.String())
		}
	}
	if !h.GetComplete() && len(kinds) == 0 {
		kinds = []string{"incomplete"}
	}
	// Messages have ports and counts in them that are different each time.
	now := strings.Join(kinds, " ")
	target := targetName(h.GetTarget())
	key := methodName(h.GetMethod()) + " " + target + " " + h.GetTarget().GetDevice().GetContext().String()

	c.mu.Lock()
	before := c.told[key]
	if now == "" {
		delete(c.told, key)
	} else {
		if c.told == nil {
			c.told = map[string]string{}
		}
		c.told[key] = now
	}
	c.mu.Unlock()
	switch now {
	case before:
	case "":
		c.log.Info("a run is fine again", "method", methodName(h.GetMethod()), "target", target)
	default:
		c.log.Warn("a run had something to say", "method", methodName(h.GetMethod()), "target", target,
			"complete", h.GetComplete(), "errors", messages)
	}
}

// forget starts over. Under a new config, everything is worth saying again.
func (c *complaints) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.told)
}
