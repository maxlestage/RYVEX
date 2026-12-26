//! Integers wider than 128 bits and vectors of `i128`, in hand-written LLVM
//! IR run by the interpreter, before and after the optimizer. The results
//! are those of integers without a limit, cut to the width.

use ryvex_ir::{interp, verify};
use ryvex_llvm::Arch;

/// What `main` returns, the same before and after the optimizer.
fn value(text: &str) -> i64 {
    let m = ryvex_llvm::import(text, Arch::X86_64).unwrap_or_else(|e| panic!("import: {e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("verify: {e}"));
    let mut opt = m.clone();
    ryvex_opt::optimize(&mut opt, ryvex_opt::Level::O2);
    let [a, b] =
        [&m, &opt].map(|m| interp::run(m, "main", &[], 10_000_000).unwrap_or_else(|e| panic!("run: {e}")).code);
    assert_eq!(a, b, "the optimizer changed the result");
    a
}

/// `main` returns whether `want` is what `text`, the body of a function of
/// two integers of a width, gives in `%r`.
fn gives(ty: &str, body: &str, x: &str, y: &str, want: &str) -> bool {
    value(&format!(
        "define i1 @t({ty} %x, {ty} %y) noinline {{\n{body}  %same = icmp eq {ty} %r, {want}\n  ret i1 %same\n}}\n         define i32 @main() {{\n  %a = call i1 @t({ty} {x}, {ty} {y})\n  %b = zext i1 %a to i32\n  ret i32 %b\n}}\n"
    )) == 1
}

#[test]
fn arithmetic_of_wide_integers() {
    #[rustfmt::skip]
    let cases = [
        (136, "add", "272841216452417986530", "234456428737743182857", "507297645190161169387"),
        (136, "sub", "9581280013808302855429178600378901672533", "-4840190486387025791479047507212865051921", "14421470500195328646908226107591766724454"),
        (136, "mul", "18964339105902930774139955059027168055109", "-39683471724763788956069745760915646256990", "87695246914568196892871992677225705898"),
        (136, "xor", "40435184307378658613", "-20121760981022480372721288861614865635299", "-20121760981022480372685467897975245294296"),
        (136, "shl", "-2721654982243310770899159770921252634498", "100", "35089023100016487259603145731821090635776"),
        (136, "lshr", "14626159992381615004236150396504402181291", "63", "1585771443886071596926"),
        (136, "ashr", "258876099363416745618", "64", "14"),
        (192, "add", "135398416918510197622349806860460251051991797606820921894", "-1941871982511245054244733685963306200087259424658197325151", "-1806473565592734856622383879102845949035267627051376403257"),
        (192, "sub", "47218317154545379399076502159", "408888592738422403900588533185442608162472696699814368145", "-408888592738422403900588533138224291007927317300737865986"),
        (192, "mul", "37438345153442364830128098438", "-1139180484369827411128716375491570823931606452442959821909", "611291445387474998161270472947258075469185781931799031682"),
        (192, "xor", "-1332388270456800052702997611864103916768448137554943897678", "1811596147494803470884544488", "-1332388270456800052702997611865605987540015293218077896614"),
        (192, "shl", "3702103768944540854258955797", "64", "68291760760035504180862039232996203749233917952"),
        (192, "lshr", "-1533267372860129305804374151164229329920698231125261440985", "63", "514327552176267511567098631065077965981"),
        (192, "ashr", "70727859317327741663961083994", "96", "0"),
        (200, "add", "150514489006452891765127795390539362113357383045131550387543", "-353097028213584213389917152791233575135680431234362517055990", "-202582539207131321624789357400694213022323048189230966668447"),
        (200, "sub", "512751117894959443928596337292557647927699564910644817311492", "547038090049236600366799716002722058620715189825272444274074", "-34286972154277156438203378710164410693015624914627626962582"),
        (200, "mul", "1248244445336051657786666624461", "-497641500817930435970493005191334128164134201201435138380036", "620617344240201327106539959910174802448117491459794851924940"),
        (200, "and", "70045762204504851769771842505", "-648170019493224283904092341564940297133810360691712196249473", "30407237535551265997217355849"),
        (200, "shl", "1243538359780204754407619441875", "1", "2487076719560409508815238883750"),
        (200, "lshr", "172079352284025291258484679126712588991013688510737180655550", "100", "135746673612621576627430100021"),
        (200, "ashr", "227826233241054657208217915428656356374371480632305951491544", "65", "6175242425728517633440337265432396680105"),
        (256, "add", "46755619963281703754050752438962615425035755888043701994511477560546040463714", "52516342483719482212952433987480388503895001441754730663113768016872695425340", "-16520126790315009456567798582244903924339227335842131381832338430494393750882"),
        (256, "sub", "266107266208592035563246552935270361956", "-43194506040697562596671624048304943345397666083603265330639681889439967035055", "43194506040697562596671624048304943345663773349811857366202928442375237397011"),
        (256, "mul", "239718574238986416234827446629112630162", "121038031440638190556898934169395578509", "29015064325643398052356568143345024081234948784309068798683903255610552388458"),
        (256, "xor", "1340948866986107780817801785215023866438468184553858741188859722284555202940", "-32886655816718279221368178389971311324627203369832170256233184998649243505779", "-33590876941469080629423408414795181790278164216736013770611985639709596214543"),
        (256, "shl", "277901690912331500008425721221677595179", "100", "352282245289456909976424092978012299702312149901235505960452624482304"),
        (256, "lshr", "-30357519207869697098430031705412943373200952951216016989061517598714342699892", "255", "1"),
        (256, "ashr", "-2764861196275372558841122061092445225684243414519451692884995688261455312937", "64", "-149883425781131480430579298190085282311127476944737193723"),
        (256, "add", "340282366920938463463374607431768211455", "1", "340282366920938463463374607431768211456"),
        (256, "sub", "0", "1", "-1"),
        (256, "shl", "-1", "0", "-1"),
        (256, "lshr", "-1", "128", "340282366920938463463374607431768211455"),
        (256, "ashr", "-57896044618658097711785492504343953926634992332820282019728792003956564819968", "255", "-1"),
        (192, "or", "340282366920938463463374607431768211456", "9223372036854775808", "340282366920938463472597979468622987264"),
        (256, "mul", "340282366920938463463374607431768211455", "340282366920938463463374607431768211455", "-680564733841876926926749214863536422911"),
    ];
    for (bits, op, x, y, want) in cases {
        let ty = format!("i{bits}");
        // With both known only when the program runs, then with the second
        // one a constant.
        for y_there in ["%y", y] {
            let body = format!("  %r = {op} {ty} %x, {y_there}\n");
            assert!(gives(&ty, &body, x, y, want), "{op} {ty} {x}, {y_there} ({y})");
        }
        let wrong = if want == "7" { "8" } else { "7" };
        assert!(!gives(&ty, &format!("  %r = {op} {ty} %x, %y\n"), x, y, wrong), "{op} {ty} {x}, {y}");
    }
}

/// Every condition, on numbers that differ in one word, or by the sign alone.
#[test]
fn comparisons_of_wide_integers() {
    let numbers: [&str; 7] = [
        "-3138550867693340381917894711603833208051177722232017256448",
        "-340282366920938463463374607431768211457",
        "-1",
        "0",
        "18446744073709551616",
        "340282366920938463463374607431768211456",
        "3138550867693340381917894711603833208051177722232017256447",
    ];
    for (i, x) in numbers.iter().enumerate() {
        for (j, y) in numbers.iter().enumerate() {
            // Without a sign, the negative ones are above the others.
            let unsigned = |k: usize| if k < 3 { k + 7 } else { k };
            let signs = [("s", i.cmp(&j)), ("u", unsigned(i).cmp(&unsigned(j)))];
            let mut conds = vec![("eq".to_string(), i == j), ("ne".to_string(), i != j)];
            for (sign, order) in signs {
                conds.push((format!("{sign}lt"), order.is_lt()));
                conds.push((format!("{sign}le"), order.is_le()));
                conds.push((format!("{sign}gt"), order.is_gt()));
                conds.push((format!("{sign}ge"), order.is_ge()));
            }
            let mut text = String::from("define i32 @t(i192 %x, i192 %y) noinline {\n");
            let mut last = "0".to_string();
            let mut want = 0;
            for (k, (cond, is)) in conds.iter().enumerate() {
                text += &format!("  %c{k} = icmp {cond} i192 %x, %y\n  %z{k} = zext i1 %c{k} to i32\n");
                text += &format!("  %s{k} = shl i32 %z{k}, {k}\n  %o{k} = or i32 {last}, %s{k}\n");
                last = format!("%o{k}");
                want |= i64::from(*is) << k;
            }
            text += &format!("  ret i32 {last}\n}}\ndefine i32 @main() {{\n");
            text += &format!("  %r = call i32 @t(i192 {x}, i192 {y})\n  ret i32 %r\n}}\n");
            assert_eq!(value(&text), want, "{x} and {y}");
        }
    }
}

/// The bits of a vector as one number and back, as programs shift a vector
/// by whole elements; the high half of a product of two `i128`.
#[test]
fn bits_of_vectors_and_products_of_two_halves() {
    let text = "
define internal i32 @shifted(<8 x i32> %v) noinline {
  %n = bitcast <8 x i32> %v to i256
  %s = lshr i256 %n, 96
  %w = bitcast i256 %s to <8 x i32>
  %a = extractelement <8 x i32> %w, i32 0
  %b = extractelement <8 x i32> %w, i32 4
  %c = extractelement <8 x i32> %w, i32 5
  %t = trunc i256 %s to i32
  %ab = sub i32 %b, %a
  %abc = add i32 %ab, %c
  %same = icmp eq i32 %a, %t
  %r = select i1 %same, i32 %abc, i32 -1
  ret i32 %r
}
define i64 @high(i128 %x, i128 %y) noinline {
  %a = zext i128 %x to i256
  %b = zext i128 %y to i256
  %p = mul nuw i256 %a, %b
  %h = lshr i256 %p, 128
  %t = trunc nuw i256 %h to i128
  %u = lshr i128 %t, 64
  %r = trunc i128 %u to i64
  ret i64 %r
}
define i32 @main() {
  %a = call i32 @shifted(<8 x i32> <i32 1, i32 2, i32 3, i32 40, i32 5, i32 6, i32 7, i32 90>)
  %h = call i64 @high(i128 -1, i128 -2)
  %ok = icmp eq i64 %h, -1
  %b = zext i1 %ok to i32
  %s = shl i32 %b, 8
  %r = or i32 %a, %s
  ret i32 %r
}
";
    assert_eq!(value(text), 0x100 | 50);
}

/// A vector whose elements take two words each: the products of four
/// numbers of 64 bits, and a choice among them.
#[test]
fn vectors_of_i128() {
    let text = "
define <2 x i64> @high(<2 x i64> %x, <2 x i64> %y) noinline {
  %a = zext <2 x i64> %x to <2 x i128>
  %b = zext <2 x i64> %y to <2 x i128>
  %p = mul nuw <2 x i128> %a, %b
  %h = lshr <2 x i128> %p, splat (i128 64)
  %t = trunc nuw <2 x i128> %h to <2 x i64>
  ret <2 x i64> %t
}
define internal i64 @larger(<2 x i128> %x, <2 x i128> %y) noinline {
  %c = icmp sgt <2 x i128> %x, %y
  %s = select <2 x i1> %c, <2 x i128> %x, <2 x i128> %y
  %l = extractelement <2 x i128> %s, i32 0
  %h = extractelement <2 x i128> %s, i32 1
  %d = sub i128 %h, %l
  %r = trunc i128 %d to i64
  ret i64 %r
}
define i32 @main() {
  %a = call <2 x i64> @high(<2 x i64> <i64 -1, i64 4294967296>, <2 x i64> <i64 -1, i64 21474836480>)
  %l = extractelement <2 x i64> %a, i32 0
  %h = extractelement <2 x i64> %a, i32 1
  %okl = icmp eq i64 %l, -2
  %okh = icmp eq i64 %h, 5
  %b = call i64 @larger(<2 x i128> <i128 -5, i128 77>, <2 x i128> <i128 -9, i128 -77>)
  %okb = icmp eq i64 %b, 82
  %x = and i1 %okl, %okh
  %y = and i1 %x, %okb
  %r = zext i1 %y to i32
  ret i32 %r
}
";
    assert_eq!(value(text), 1);
}

/// The smaller and the greater of each element, by one comparison for its
/// two words.
#[test]
fn smallest_and_greatest_of_vectors_of_i128() {
    // The first elements differ by their high words, the second ones by the
    // low ones, and not the same way.
    let (x, y) = ("<i128 -36893488147419103232, i128 7>", "<i128 5, i128 6>");
    for (op, first, second) in [
        ("smin", "-36893488147419103232", "6"),
        ("smax", "5", "7"),
        ("umin", "5", "6"),
        ("umax", "-36893488147419103232", "7"),
    ] {
        let body = format!("  %r = call <2 x i128> @llvm.{op}.v2i128(<2 x i128> %x, <2 x i128> %y)\n");
        let text = format!(
            "define internal i32 @t(<2 x i128> %x, <2 x i128> %y) noinline {{\n{body}  \
             %c = icmp eq <2 x i128> %r, <i128 {first}, i128 {second}>\n  %b = bitcast <2 x i1> %c to i2\n  \
             %z = zext i2 %b to i32\n  ret i32 %z\n}}\n\
             define i32 @main() {{\n  %r = call i32 @t(<2 x i128> {x}, <2 x i128> {y})\n  ret i32 %r\n}}\n"
        );
        assert_eq!(value(&text), 3, "{op}");
    }
}

/// What a sum or a difference of two `i128` is when it is past a bound.
#[test]
fn saturated_sums_of_i128() {
    let (max, min) = ("170141183460469231731687303715884105727", "-170141183460469231731687303715884105728");
    for (op, x, y, want) in [
        ("uadd", "-1", "1", "-1"),
        ("uadd", "18446744073709551615", "1", "18446744073709551616"),
        ("usub", "5", "6", "0"),
        ("usub", "18446744073709551616", "1", "18446744073709551615"),
        ("usub", "-1", max, min),
        ("sadd", max, "1", max),
        ("sadd", min, "-1", min),
        ("sadd", min, max, "-1"),
        ("ssub", min, "1", min),
        ("ssub", max, "-1", max),
        ("ssub", "-1", min, max),
        ("ssub", "0", min, max),
    ] {
        let body = format!("  %r = call i128 @llvm.{op}.sat.i128(i128 %x, i128 %y)\n");
        assert!(gives("i128", &body, x, y, want), "{op} {x}, {y}");
    }
}

/// The words of a constant above its 128 first bits, without its sign.
#[test]
fn constants_of_more_than_128_bits() {
    let text = "
define i64 @f(i256 %x) noinline {
  %h = lshr i256 %x, 128
  %t = trunc i256 %h to i64
  ret i64 %t
}
define i32 @main() {
  %a = call i64 @f(i256 170141183460469231731687303715884105728)
  %b = call i64 @f(i256 1701411834604692317316873037158841057281)
  %c = shl i64 %b, 8
  %d = or i64 %a, %c
  %r = trunc i64 %d to i32
  ret i32 %r
}
";
    assert_eq!(value(text), 5 << 8);
}

#[test]
fn a_division_of_wide_integers_is_refused() {
    let text = "define void @f(ptr %p) {\n  %x = load i256, ptr %p\n  %r = udiv i256 %x, 10\n  store i256 %r, ptr %p\n  ret void\n}\n";
    let e = ryvex_llvm::import(text, Arch::X86_64).expect_err("refused").to_string();
    assert!(e.contains("udiv on i256"), "{e}");
}
