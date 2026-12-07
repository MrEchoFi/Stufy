package main

import (
	"os"

	"github.com/MrEchoFi/stufy/cmd/stufy"
)

func main() {
	os.Exit(stufy.Execute(os.Args[1:]))
}
