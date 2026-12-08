// The first program: fmt, and the standard error.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("hello, world")
	fmt.Printf("%d %s %5.2f %x %q %v %t\n", 42, "go", 3.14159, 255, "quoted", []int{1, 2, 3}, true)
	fmt.Fprintln(os.Stderr, "written to the standard error")
}
