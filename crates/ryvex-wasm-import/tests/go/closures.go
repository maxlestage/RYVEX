// Closures, defer, panic and recover, interfaces, generics, errors.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func counter() func() int {
	n := 0
	return func() int {
		n++
		return n
	}
}

func compose[T any](fs ...func(T) T) func(T) T {
	return func(x T) T {
		for _, f := range fs {
			x = f(x)
		}
		return x
	}
}

func mapSlice[T, U any](xs []T, f func(T) U) []U {
	out := make([]U, 0, len(xs))
	for _, x := range xs {
		out = append(out, f(x))
	}
	return out
}

type number interface {
	~int | ~int64 | ~float64
}

func sum[T number](xs []T) T {
	var s T
	for _, x := range xs {
		s += x
	}
	return s
}

type shape interface {
	area() float64
	name() string
}

type rect struct{ w, h float64 }
type circle struct{ r float64 }

func (r rect) area() float64   { return r.w * r.h }
func (r rect) name() string    { return "rect" }
func (c circle) area() float64 { return 3.141592653589793 * c.r * c.r }
func (c circle) name() string  { return "circle" }

type stack[T any] struct{ items []T }

func (s *stack[T]) push(x T) { s.items = append(s.items, x) }
func (s *stack[T]) pop() (T, bool) {
	var zero T
	if len(s.items) == 0 {
		return zero, false
	}
	x := s.items[len(s.items)-1]
	s.items = s.items[:len(s.items)-1]
	return x, true
}

var errNotFound = errors.New("not found")

type parseError struct {
	line int
	msg  string
}

func (e *parseError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

func find(key string) error {
	if key == "" {
		return &parseError{3, "empty key"}
	}
	return fmt.Errorf("find %q: %w", key, errNotFound)
}

func safeDivide(a, b int) (result int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("recovered: %v", r)
		}
	}()
	return a / b, nil
}

func deferOrder() {
	for i := 0; i < 3; i++ {
		defer fmt.Println("deferred", i)
	}
	fmt.Println("body done")
}

func deep(n int) int {
	if n == 0 {
		panic("bottom reached")
	}
	return deep(n-1) + 1
}

func fib(n int) int {
	if n < 2 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func main() {
	c1, c2 := counter(), counter()
	fmt.Println(c1(), c1(), c1(), c2())
	inc := func(x int) int { return x + 1 }
	double := func(x int) int { return x * 2 }
	fmt.Println(compose(inc, double, inc)(5))
	fmt.Println(mapSlice([]int{1, 2, 3}, func(x int) string { return strings.Repeat("*", x) }))
	fmt.Println(sum([]int{1, 2, 3, 4}), sum([]float64{0.5, 0.25}))
	var funcs []func() int
	for i := 0; i < 3; i++ {
		funcs = append(funcs, func() int { return i * i })
	}
	for _, f := range funcs {
		fmt.Print(f(), " ")
	}
	fmt.Println()

	shapes := []shape{rect{3, 4}, circle{1}, rect{1, 1}}
	for _, s := range shapes {
		fmt.Printf("%s %.3f\n", s.name(), s.area())
	}
	var any interface{} = shapes[1]
	if c, ok := any.(circle); ok {
		fmt.Println("a circle of radius", c.r)
	}
	switch v := any.(type) {
	case rect:
		fmt.Println("rect", v.w)
	case fmt.Stringer:
		fmt.Println("stringer")
	default:
		fmt.Printf("%T\n", v)
	}

	st := &stack[string]{}
	st.push("a")
	st.push("b")
	x, _ := st.pop()
	y, _ := st.pop()
	_, ok := st.pop()
	fmt.Println(x, y, ok)

	err := find("k")
	fmt.Println(err, errors.Is(err, errNotFound))
	var pe *parseError
	err = find("")
	fmt.Println(errors.As(err, &pe), pe.line, err)

	deferOrder()
	fmt.Println(safeDivide(10, 2))
	fmt.Println(safeDivide(1, 0))
	func() {
		defer func() {
			r := recover()
			fmt.Println("recovered:", r)
		}()
		var arr []int
		_ = arr[5]
	}()
	func() {
		defer func() { fmt.Println("recovered:", recover()) }()
		var p *rect
		fmt.Println(p.w)
	}()
	func() {
		defer func() { fmt.Println("recovered:", recover()) }()
		var m map[string]int
		m["x"] = 1
	}()
	func() {
		defer func() { fmt.Println("recovered:", recover()) }()
		deep(1000)
	}()
	func() {
		defer func() { fmt.Println("recovered:", recover()) }()
		var s shape
		fmt.Println(s.name())
	}()
	fmt.Println(fib(25))

	if len(os.Args) > 1 && os.Args[1] == "panic" {
		defer fmt.Println("deferred before the panic")
		panic(errors.New("unrecovered"))
	}
}
