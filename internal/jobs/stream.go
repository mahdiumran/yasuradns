package jobs

import (
	"sync"
	"time"
)

type Line struct {
	Seq    int64     `json:"seq"`
	Stream string    `json:"stream"`
	Text   string    `json:"text"`
	TS     time.Time `json:"ts"`
}

const subscriberBuffer = 256

type subscriber struct {
	ch chan Line
}

type stream struct {
	mu   sync.Mutex
	subs map[*subscriber]struct{}
}

func (s *stream) subscribe() (<-chan Line, func()) {
	sub := &subscriber{ch: make(chan Line, subscriberBuffer)}
	s.mu.Lock()
	if s.subs == nil {
		s.subs = map[*subscriber]struct{}{}
	}
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	cancel := func() {
		s.mu.Lock()
		if _, ok := s.subs[sub]; ok {
			delete(s.subs, sub)
			close(sub.ch)
		}
		s.mu.Unlock()
	}
	return sub.ch, cancel
}

func (s *stream) publish(ln Line) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.subs {
		select {
		case sub.ch <- ln:
		default:
			// drop-oldest
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ln:
			default:
			}
		}
	}
}
