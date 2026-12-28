// What two files of a program of C++ share: inline functions, templates,
// their static objects and tables of virtual functions, which both have and
// the program has once.
#pragma once
#include <algorithm>
#include <cstdio>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

struct Log {
  const char *name;
  explicit Log(const char *n) : name(n) { std::printf("+%s\n", name); }
  ~Log() { std::printf("-%s\n", name); }
};
template <class T>
struct Counter {
  static int n;
  static Log log;
  Counter() {
    n++;
    (void)&log;
  }
};
template <class T>
int Counter<T>::n = 40;
template <class T>
Log Counter<T>::log{"counter"};
inline int calls() {
  static int n = [] {
    std::puts("once");
    return 0;
  }();
  return ++n;
}
inline std::vector<int> all{1, 2, 3};

struct Base {
  virtual ~Base() = default;
  virtual std::string name() const = 0;
  virtual int size() const { return 1; }
};
struct A : virtual Base {
  int a = 3;
  std::string name() const override;
};
struct B : virtual Base {
  double b = 2.5;
  std::string name() const override { return "B"; }
  int size() const override { return 2; }
};
struct C : A, B {
  std::string name() const override { return "C" + A::name() + B::name(); }
  int size() const override { return 3; }
};
std::unique_ptr<Base> make(int);
int other();
