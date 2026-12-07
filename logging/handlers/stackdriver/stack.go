package stackdriver

import (
	"fmt"
	"runtime"
	"strings"
)

// Stack represents a captured call stack of program counters.
type Stack []uintptr

// String formats the captured call stack as a multi-line string.
func (s *Stack) String() string {
	if s == nil || len(*s) == 0 {
		return ""
	}
	var sb strings.Builder
	frames := runtime.CallersFrames(*s)
	for {
		f, more := frames.Next()
		if !strings.HasSuffix(f.File, "stackdriver/stack.go") {
			fmt.Fprintf(&sb, "\nat %s:%d\n   --> %s", f.File, f.Line, f.Function)
		}
		if !more {
			return sb.String()
		}
	}
}

// Slice formats the captured call stack as a slice of frame strings.
func (s *Stack) Slice() []string {
	if s == nil || len(*s) == 0 {
		return nil
	}
	var out []string
	frames := runtime.CallersFrames(*s)
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "log/slog.") && !strings.HasSuffix(f.File, "stackdriver/stack.go") {
			out = append(out, fmt.Sprintf("%s:%d (%s)", f.File, f.Line, f.Function))
		}
		if !more {
			return out
		}
	}
}

// CaptureStack captures up to 32 call stack frames starting from the caller.
func CaptureStack() *Stack {
	const depth = 32
	var pcs [depth]uintptr
	n := runtime.Callers(3, pcs[:])
	s := Stack(pcs[:n])
	return &s
}
