// A prime sieve: the primes below ten million, bit by bit.
package main

import "fmt"

func main() {
	const n = 10_000_000
	composite := make([]bool, n+1)
	count := 0
	var last, sum int
	for i := 2; i <= n; i++ {
		if composite[i] {
			continue
		}
		count++
		last = i
		sum += i
		for j := i * i; j <= n; j += i {
			composite[j] = true
		}
	}
	fmt.Println(count, last, sum)
	// The twin primes below a million, counted from the same table.
	twins := 0
	for i := 3; i+2 < 1_000_000; i += 2 {
		if !composite[i] && !composite[i+2] {
			twins++
		}
	}
	fmt.Println(twins)
}
