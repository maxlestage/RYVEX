// What a program gets from its process: arguments, environment, the
// standard input, and the exit code it leaves.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

func main() {
	fmt.Println("arguments:", len(os.Args)-1)
	for i, a := range os.Args[1:] {
		fmt.Printf("  %d: %q\n", i+1, a)
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: process COMMAND")
		os.Exit(64)
	}
	switch os.Args[1] {
	case "env":
		// The variables whose names start with RYVEX_, sorted.
		var mine []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "RYVEX_") {
				mine = append(mine, kv)
			}
		}
		sort.Strings(mine)
		fmt.Println(mine)
		v, ok := os.LookupEnv("RYVEX_MISSING")
		fmt.Printf("%q %v %q\n", v, ok, os.Getenv("RYVEX_GREETING"))
	case "lines":
		// Numbers the lines of the input and sums the integers in them.
		sc := bufio.NewScanner(os.Stdin)
		n, sum := 0, 0
		for sc.Scan() {
			n++
			line := sc.Text()
			for _, w := range strings.Fields(line) {
				if x, err := strconv.Atoi(w); err == nil {
					sum += x
				}
			}
			fmt.Printf("%3d| %s\n", n, strings.ToUpper(line))
		}
		fmt.Println("lines:", n, "sum:", sum)
	case "bytes":
		// The whole input at once, which may be large.
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read:", err)
			os.Exit(1)
		}
		var hash uint32 = 2166136261
		for _, b := range data {
			hash = (hash ^ uint32(b)) * 16777619
		}
		fmt.Println(len(data), hash)
	case "exit":
		code, _ := strconv.Atoi(os.Args[2])
		fmt.Fprintln(os.Stderr, "exiting with", code)
		defer fmt.Println("never printed: os.Exit does not run deferred calls")
		os.Exit(code)
	case "open":
		// There is no file system: opening fails, and the program goes on.
		_, err := os.Open("/definitely/not/here.txt")
		fmt.Println("open failed:", err != nil)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}
