package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

func main() {
	state, err := term.GetState(syscall.Stdin)
	if err != nil {
		slog.Error("Unable to get terminal state", "error", err)
	}
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, os.Interrupt)
	defer func() {
		signal.Stop(signalChan)
		err = term.Restore(syscall.Stdin, state)
		if err != nil {
			slog.Error("Unable to restore terminal state", "error", err)
		}
	}()
	fmt.Print("Enter Password: ")
	bytePassword, err := term.ReadPassword(syscall.Stdin)
	if err != nil {
		slog.Error("Unable to read password", "error", err)
		os.Exit(1)
	}
	bytePassword, err = bcrypt.GenerateFromPassword(bytePassword, 7)
	if err != nil {
		slog.Error("Unable to generate password", "error", err)
		os.Exit(1)
	}
	fmt.Println()
	fmt.Printf("%s\n", bytePassword)
}
