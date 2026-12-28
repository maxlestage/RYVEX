// Calls whose type is not that of the function, as C without prototypes
// makes them: what the function does not take is left out, what the call
// does not give is zero, a scalar of the same size is given by its bits.
void put_i32(int);
int three(int a, int b, int c) { return a * 100 + b * 10 + c; }
void nothing(int a) { put_i32(a); }
int seventy() { return 77; }
float twice(float x) { return x * 2; }
int main(void) {
  put_i32(((int (*)(int, int, int, int))three)(1, 2, 3, 4));
  ((int (*)(int))nothing)(9);
  put_i32(seventy(1, 2, 3));
  put_i32(((int (*)(int))twice)(0x40000000));
  // No value of `three` is a double: the machine stops.
  put_i32(((int (*)(double))three)(1.5));
  return 1;
}
