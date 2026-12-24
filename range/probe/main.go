// Command probe looks at Vigil's kernel part from the attack range.
//
//	probe load         load the programs, print facts, keep the rules alive
//	probe weigh        print how hard each program is to verify
//	probe cost COMMAND print what the programs cost while a command runs
//	probe author PID   print who a process acts for
//	probe rule N MODE  set a rule: 0 off, 1 rehearsing, 2 armed
package main

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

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
		return errors.New("say what to do: load, weigh, cost, author or rule")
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
	case "cost":
		return cost(args[1:])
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

// cost runs a command and prints, for each program, how often it ran, how long
// one run took and how long all of them did.
func cost(command []string) error {
	if len(command) == 0 {
		return errors.New("say what to run")
	}
	counting, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		return fmt.Errorf("have the kernel count: %w", err)
	}
	defer counting.Close()
	before, err := kernel.Costs()
	if err != nil {
		return err
	}
	run := exec.Command(command[0], command[1:]...)
	run.Stdout, run.Stderr = os.Stderr, os.Stderr
	if err := run.Run(); err != nil {
		return err
	}
	after, err := kernel.Costs()
	if err != nil {
		return err
	}
	names := slices.SortedFunc(maps.Keys(after), func(a, b string) int {
		return cmp.Compare(after[b].Time-before[b].Time, after[a].Time-before[a].Time)
	})
	var total time.Duration
	for _, name := range names {
		runs, spent := after[name].Runs-before[name].Runs, after[name].Time-before[name].Time
		if runs == 0 {
			continue
		}
		total += spent
		fmt.Printf("%-20s %9d × %6d ns = %8.1f ms\n", name, runs, spent.Nanoseconds()/int64(runs), float64(spent.Microseconds())/1000)
	}
	fmt.Printf("total %.1f ms\n", float64(total.Microseconds())/1000)
	return nil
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
