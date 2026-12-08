// Maps, slices, strings, sort and strconv.
package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type person struct {
	name string
	age  int
}

func main() {
	// Slices.
	s := []int{5, 2, 8, 1, 9, 3}
	s = append(s, 7, 4, 6)
	fmt.Println(s, len(s), cap(s) >= len(s))
	fmt.Println(s[2:5], s[:3], s[6:])
	t := make([]int, len(s))
	copy(t, s)
	sort.Ints(t)
	fmt.Println(t, sort.SearchInts(t, 7))
	grid := make([][]int, 4)
	for i := range grid {
		grid[i] = make([]int, 4)
		for j := range grid[i] {
			grid[i][j] = i * j
		}
	}
	fmt.Println(grid)
	var big []int
	for i := 0; i < 100000; i++ {
		big = append(big, i*i%1000)
	}
	total := 0
	for _, x := range big {
		total += x
	}
	fmt.Println(len(big), total)

	// Maps.
	m := map[string]int{"one": 1, "two": 2, "three": 3}
	m["four"] = 4
	delete(m, "two")
	v, ok := m["two"]
	fmt.Println(len(m), m["three"], v, ok)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println(keys)
	fmt.Println(m) // fmt prints maps with their keys sorted
	counts := map[rune]int{}
	for _, r := range "the quick brown fox jumps over the lazy dog" {
		counts[r]++
	}
	fmt.Println(counts['o'], counts['e'], counts[' '], len(counts))
	squares := make(map[int]int)
	for i := 0; i < 10000; i++ {
		squares[i] = i * i
	}
	fmt.Println(len(squares), squares[9999])
	nested := map[string][]person{}
	nested["a"] = append(nested["a"], person{"Ada", 36}, person{"Alan", 41})
	nested["g"] = append(nested["g"], person{"Grace", 85})
	fmt.Println(nested["a"], len(nested["g"]), nested["z"] == nil)

	// Sorting with a comparison, and stability.
	people := []person{{"Linus", 55}, {"Ada", 36}, {"Grace", 85}, {"Alan", 41}, {"Ken", 55}}
	sort.Slice(people, func(i, j int) bool { return people[i].name < people[j].name })
	fmt.Println(people)
	sort.SliceStable(people, func(i, j int) bool { return people[i].age < people[j].age })
	fmt.Println(people)

	// Strings.
	str := "Hello, 世界! Привет"
	fmt.Println(len(str), utf8.RuneCountInString(str), strings.ToUpper(str))
	fmt.Println(strings.Split("a,b,c,d", ","), strings.Join([]string{"x", "y", "z"}, "-"))
	fmt.Println(strings.Contains(str, "世界"), strings.Index(str, "!"), strings.Repeat("ab", 5))
	fmt.Println(strings.Fields("  several   words here  "), strings.TrimSpace("  trim  ")+"|")
	fmt.Println(strings.Replace("oink oink oink", "k", "ky", 2), strings.HasPrefix(str, "Hello"))
	var sb strings.Builder
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&sb, "%d;", i*i)
	}
	fmt.Println(sb.String(), sb.Len())
	for i, r := range "héllo" {
		fmt.Print(i, ":", string(r), " ")
	}
	fmt.Println()
	bytes := []byte("bytes")
	bytes[0] = 'B'
	fmt.Println(string(bytes), []rune("日本")[1] == '本')

	// strconv.
	n, err := strconv.Atoi("12345")
	fmt.Println(n+1, err)
	_, err = strconv.Atoi("12a")
	fmt.Println(err)
	f, _ := strconv.ParseFloat("2.718281828", 64)
	fmt.Println(f, strconv.FormatFloat(f, 'e', 4, 64), strconv.Itoa(-99)+"!")
	b, _ := strconv.ParseBool("true")
	h, _ := strconv.ParseInt("-ff", 16, 64)
	u, _ := strconv.ParseUint("18446744073709551615", 10, 64)
	fmt.Println(b, h, u, strconv.Quote("tab\there"), strconv.FormatInt(255, 2))
	fmt.Println(1e100, 1.0/3.0, float32(0.1), 1<<62, -7/2, -7%3, 7.0/2)
}
