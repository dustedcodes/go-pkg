package prettylog

import (
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"testing"
)

type captureStream struct {
	lines [][]byte
}

func (cs *captureStream) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	cs.lines = append(cs.lines, cp)
	return len(p), nil
}

func Test_WritesToProvidedStream(t *testing.T) {
	cs := &captureStream{}
	handler := New(nil, WithDestinationWriter(cs), WithOutputEmptyAttrs())
	logger := slog.New(handler)

	logger.Info("testing logger")
	if len(cs.lines) != 1 {
		t.Fatalf("expected 1 line logged, got: %d", len(cs.lines))
	}

	lineMatcher := regexp.MustCompile(`\[\d{2}:\d{2}:\d{2}\.\d{3}\] INFO: testing logger \{\}`)
	line := string(cs.lines[0])
	if !lineMatcher.MatchString(line) {
		t.Errorf("expected `testing logger {}` but found `%s`", line)
	}
	if !strings.HasSuffix(line, "\n") {
		t.Errorf("expected line to be terminated with `\\n` but found `%s`", line[len(line)-1:])
	}
}

func Test_SkipEmptyAttributes(t *testing.T) {
	cs := &captureStream{}
	handler := New(nil, WithDestinationWriter(cs))
	logger := slog.New(handler)

	logger.Info("testing logger")
	if len(cs.lines) != 1 {
		t.Fatalf("expected 1 line logged, got: %d", len(cs.lines))
	}

	lineMatcher := regexp.MustCompile(`\[\d{2}:\d{2}:\d{2}\.\d{3}\] INFO: testing logger`)
	line := string(cs.lines[0])
	if !lineMatcher.MatchString(line) {
		t.Errorf("expected `testing logger` but found `%s`", line)
	}
	if !strings.HasSuffix(line, "\n") {
		t.Errorf("expected line to be terminated with `\\n` but found `%s`", line[len(line)-1:])
	}
}

func Test_WithAttrsPreservesOutputEmptyAttrsAndNestedGroupKeys(t *testing.T) {
	cs := &captureStream{}
	handler := New(nil, WithDestinationWriter(cs), WithOutputEmptyAttrs())
	derived := slog.New(handler).WithGroup("event")
	derived.Info("hello", "msg", "nested-message")

	if len(cs.lines) != 1 {
		t.Fatalf("expected 1 line logged, got: %d", len(cs.lines))
	}
	if !strings.Contains(string(cs.lines[0]), `"msg": "nested-message"`) {
		t.Errorf("expected nested group msg attribute to be preserved, got: %s", string(cs.lines[0]))
	}
}

func Test_ConcurrentWritesAreRaceSafe(t *testing.T) {
	cs := &captureStream{}
	handler := New(nil, WithDestinationWriter(cs))
	logger := slog.New(handler)

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 10 {
				logger.Info("concurrent log", "k", "v")
			}
		})
	}
	wg.Wait()

	if len(cs.lines) != 100 {
		t.Errorf("expected 100 lines, got %d", len(cs.lines))
	}
}
