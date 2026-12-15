// Command shark captures and inspects network traffic.
package main

import (
	"fmt"
	"os"

	"github.com/urfave/cli"

	"github.com/yaklang/shark/internal/sharkcli"
)

func newApp() *cli.App {
	c := sharkcli.Command
	app := cli.NewApp()
	app.Name = c.Name
	app.Usage = c.Usage
	app.UsageText = c.UsageText
	app.HideVersion = true
	app.Flags = c.Flags
	app.Action = c.Action
	app.Commands = append(append([]cli.Command(nil), commands...), *sharkcli.WorkerCommand)
	return app
}
func main() {
	app := newApp()
	if err := app.Run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "shark:", err)
		os.Exit(1)
	}
}
