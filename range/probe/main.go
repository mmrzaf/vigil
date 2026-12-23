// Command probe looks at Vigil's kernel part from the attack range.
//
//	probe load         load the programs, print facts, keep the rules alive
//	probe weigh        print how hard each program is to verify
//	probe author PID   print who a process acts for
//	probe rule N MODE  set a rule: 0 off, 1 rehearsing, 2 armed
package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/mmrzaf/vigil/internal/sensor/kernel"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("say what to do: load, author or rule")
	}
	switch args[0] {
	case "load":
		return load()
	case "weigh":
		weights, err := kernel.Weigh()
		if err != nil {
			return err
		}
		for name, weight := range weights {
			fmt.Printf("%-20s %s\n", name, weight)
		}
		return nil
	case "author", "rule":
		k, err := kernel.Attach()
		if err != nil {
			return err
		}
		defer k.Close()
		numbers := make([]int, 0, 2)
		for _, arg := range args[1:] {
			n, err := strconv.Atoi(arg)
			if err != nil {
				return err
			}
			numbers = append(numbers, n)
		}
		if args[0] == "rule" && len(numbers) == 2 {
			return k.SetRule(kernel.Rule(numbers[0]), kernel.Mode(numbers[1]))
		}
		if args[0] != "author" || len(numbers) != 1 {
			return errors.New("wrong number of arguments")
		}
		author, err := k.AuthorOf(numbers[0])
		if err != nil {
			return err
		}
		kinds := map[kernel.AuthorKind]string{
			kernel.AuthorNone: "none", kernel.AuthorSystem: "system", kernel.AuthorOwner: "owner",
			kernel.AuthorStranger: "stranger", kernel.AuthorService: "service",
		}
		fmt.Printf("%s flags=%d origin=%x\n", kinds[author.Kind], author.Flags, author.Origin)
		return nil
	}
	return fmt.Errorf("cannot %q", args[0])
}

func load() error {
	if err := kernel.Supported(); err != nil {
		return err
	}
	began := time.Now()
	k, err := kernel.Load()
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.LabelRunning(); err != nil {
		return err
	}
	fmt.Printf("loaded in %s\n", time.Since(began).Round(time.Millisecond))
	go func() {
		for {
			if err := k.Beat(); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
			time.Sleep(5 * time.Second)
		}
	}()
	for {
		f, err := k.Next()
		if err != nil {
			return err
		}
		fmt.Printf("%+v\n", f)
	}
}
