// JSON written and read back with encoding/json: reflection, struct tags,
// maps, slices, pointers, errors.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type address struct {
	Street string `json:"street"`
	City   string `json:"city"`
}

type employee struct {
	Name    string             `json:"name"`
	Age     int                `json:"age"`
	Email   string             `json:"email,omitempty"`
	Tags    []string           `json:"tags"`
	Address *address           `json:"address,omitempty"`
	Scores  map[string]float64 `json:"scores"`
	Active  bool               `json:"active"`
	secret  string
}

func main() {
	staff := []employee{
		{Name: "Ada", Age: 36, Email: "ada@example.com", Tags: []string{"math", "engines"},
			Address: &address{"12 St James's Square", "London"}, Scores: map[string]float64{"logic": 9.5, "poetry": 7}, Active: true, secret: "x"},
		{Name: "Grace \"Amazing\" Hopper", Age: 85, Tags: nil, Scores: map[string]float64{}, Active: false},
	}
	out, err := json.Marshal(staff)
	if err != nil {
		fmt.Println("marshal:", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
	pretty, _ := json.MarshalIndent(staff[0], "", "  ")
	fmt.Println(string(pretty))

	var back []employee
	if err := json.Unmarshal(out, &back); err != nil {
		fmt.Println("unmarshal:", err)
		os.Exit(1)
	}
	fmt.Println(len(back), back[0].Name, back[0].Address.City, back[0].Scores["logic"], back[1].Tags == nil, back[1].Address == nil)

	// Free-form documents.
	doc := `{"id": 7, "title": "café 😀", "ratio": 0.25, "big": 12345678901234567890,
		"list": [1, "two", 3.5, null, true, {"deep": [[]]}], "nested": {"a": {"b": {"c": "d"}}}}`
	var anyDoc map[string]interface{}
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	if err := dec.Decode(&anyDoc); err != nil {
		fmt.Println("decode:", err)
		os.Exit(1)
	}
	fmt.Println(anyDoc["id"], anyDoc["title"], anyDoc["ratio"], anyDoc["big"])
	list := anyDoc["list"].([]interface{})
	fmt.Println(len(list), list[1], list[3] == nil, list[5])
	fmt.Println(anyDoc["nested"].(map[string]interface{})["a"])
	again, _ := json.Marshal(anyDoc)
	fmt.Println(string(again))

	// Errors with their positions.
	for _, bad := range []string{`{"name": }`, `[1, 2`, `{"age": "old"}`, `nul`} {
		var e employee
		err := json.Unmarshal([]byte(bad), &e)
		fmt.Printf("%q: %v\n", bad, err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent(">", " ")
	enc.Encode(map[string]interface{}{"z": 1, "a": []int{1, 2}, "m": "<html> & more"})
}
