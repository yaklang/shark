package utils

import (
	"errors"
	"fmt"
	"github.com/yaklang/shark/internal/log"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

func GetFileAbsDir(p string) (string, error) { return filepath.Abs(filepath.Dir(p)) }
func GetLastElement[T any](a []T) T {
	if len(a) == 0 {
		var v T
		return v
	}
	return a[len(a)-1]
}
func InterfaceToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}
func InterfaceToBytes(v any) []byte {
	if b, ok := v.([]byte); ok {
		return b
	}
	return []byte(InterfaceToString(v))
}
func StringArrayContains(a []string, s string) bool { return slices.Contains(a, s) }
func Errorf(f string, a ...any) error               { return fmt.Errorf(f, a...) }
func Error(s string) error                          { return errors.New(s) }
func Wrapf(err error, s string) error               { return fmt.Errorf("%s: %w", s, err) }
func PrintCurrentGoroutineRuntimeStack()            { debug.PrintStack() }
func Debug(f func()) {
	if log.GetLevel() == log.DebugLevel {
		f()
	}
}
func PrettifyListFromStringSplited(s, sep string) []string {
	var a []string
	for _, v := range strings.Split(s, sep) {
		if v = strings.TrimSpace(v); v != "" {
			a = append(a, v)
		}
	}
	return a
}
func WaitRoutinesFromSlice[T any](values []T, run func(T)) {
	var wg sync.WaitGroup
	for _, v := range values {
		wg.Add(1)
		go func() { defer wg.Done(); run(v) }()
	}
	wg.Wait()
}
func CacheFunc[T any](seconds int, load func() (T, error)) func() (T, error) {
	var mu sync.Mutex
	var until time.Time
	var v T
	return func() (T, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Now().Before(until) {
			return v, nil
		}
		next, err := load()
		if err == nil {
			v = next
			until = time.Now().Add(time.Duration(seconds) * time.Second)
		}
		return next, err
	}
}
