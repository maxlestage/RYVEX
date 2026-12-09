// Goroutines, channels, select, the sync package, timers: the scheduler of
// Go runs them all on the one thread of a WebAssembly module.
package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// The classic concurrent sieve: a chain of goroutines, one per prime.
func generate(ch chan<- int) {
	for i := 2; ; i++ {
		ch <- i
	}
}

func filter(in <-chan int, out chan<- int, prime int) {
	for {
		i := <-in
		if i%prime != 0 {
			out <- i
		}
	}
}

func worker(id int, jobs <-chan int, results chan<- [2]int, wg *sync.WaitGroup) {
	defer wg.Done()
	for j := range jobs {
		results <- [2]int{j, j * j}
	}
	_ = id
}

func main() {
	ch := make(chan int)
	go generate(ch)
	for i := 0; i < 25; i++ {
		prime := <-ch
		fmt.Print(prime, " ")
		ch1 := make(chan int)
		go filter(ch, ch1, prime)
		ch = ch1
	}
	fmt.Println()

	// A pool of workers on a buffered channel.
	jobs := make(chan int, 100)
	results := make(chan [2]int, 100)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go worker(w, jobs, results, &wg)
	}
	for i := 1; i <= 50; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	close(results)
	sum := 0
	for r := range results {
		sum += r[1]
	}
	fmt.Println("sum of squares:", sum)

	// A mutex and atomics under many goroutines.
	var mu sync.Mutex
	var counter int
	var hits atomic.Int64
	var wg2 sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for k := 0; k < 100; k++ {
				mu.Lock()
				counter++
				mu.Unlock()
				hits.Add(1)
			}
		}()
	}
	wg2.Wait()
	fmt.Println("counter:", counter, "hits:", hits.Load())

	// select, a timeout, and timers that fire in order.
	done := make(chan string)
	go func() {
		time.Sleep(20 * time.Millisecond)
		done <- "worked"
	}()
	select {
	case s := <-done:
		fmt.Println(s)
	case <-time.After(5 * time.Second):
		fmt.Println("timeout")
	}
	never := make(chan int)
	select {
	case <-never:
		fmt.Println("impossible")
	case <-time.After(10 * time.Millisecond):
		fmt.Println("timed out, as expected")
	}
	start := time.Now()
	order := make(chan int, 3)
	// The timers are far apart: under an emulator on a busy machine the
	// goroutines start milliseconds after one another.
	for _, d := range []int{300, 100, 200} {
		go func() {
			time.Sleep(time.Duration(d) * time.Millisecond)
			order <- d
		}()
	}
	fmt.Println("timers:", <-order, <-order, <-order)
	elapsed := time.Since(start)
	fmt.Println("slept at least 300ms:", elapsed >= 300*time.Millisecond, "and less than 30s:", elapsed < 30*time.Second)
	fmt.Println("the clock is past 2020:", time.Now().Year() > 2020)

	// sync.Once and a results channel closed by its producer.
	var once sync.Once
	for i := 0; i < 3; i++ {
		once.Do(func() { fmt.Println("once") })
	}
	squares := make(chan int)
	go func() {
		defer close(squares)
		for i := 0; i < 5; i++ {
			squares <- i * i
		}
	}()
	for s := range squares {
		fmt.Print(s, " ")
	}
	fmt.Println()
}
