// Package log routes diagnostics to stderr independently of CLI output.
package log

import (
	"io"
	"log"
	"os"
	"sync/atomic"
)

const DebugLevel int32 = 1

var level atomic.Int32
var logger = log.New(os.Stderr, "shark: ", log.LstdFlags)

func SetOutput(w io.Writer) { logger.SetOutput(w) }
func SetLevel(n int32)      { level.Store(n) }
func GetLevel() int32       { return level.Load() }
func Debugf(f string, a ...any) {
	if GetLevel() == DebugLevel {
		logger.Printf(f, a...)
	}
}
func Infof(f string, a ...any)  { Debugf(f, a...) }
func Warnf(f string, a ...any)  { logger.Printf(f, a...) }
func Errorf(f string, a ...any) { logger.Printf(f, a...) }

func Info(a ...any)  { logger.Print(a...) }
func Error(a ...any) { logger.Print(a...) }
func Fatal(a ...any) { logger.Fatal(a...) }
