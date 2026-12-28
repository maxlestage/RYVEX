{$mode objfpc}
program a;
uses SysUtils;
type TShape = class s: double; constructor create(x: double); function area: double; virtual; end;
  TCircle = class(TShape) function area: double; override; end;
constructor TShape.create(x: double); begin s := x; end;
function TShape.area: double; begin area := s * s; end;
function TCircle.area: double; begin area := 3.14159 * inherited area; end;
function fib(n: longint): longint; begin if n < 2 then fib := n else fib := fib(n-1) + fib(n-2); end;
var c: TShape; i: longint; t: double; s: set of byte; str: string;
begin
  c := TCircle.create(1.5); writeln(c.area:0:4); c.free;
  writeln(fib(24));
  t := 0; for i := 1 to 100000 do t := t + 1 / i; writeln(t:0:6);
  s := [1, 5, 9]; for i := 0 to 10 do if i in s then write(i, ' '); writeln;
  try raise Exception.create('bad'); except on e: Exception do writeln('caught ', e.message); end;
  str := 'abc'; str := str + UpperCase(str); writeln(str, length(str));
end.
