package sandbox

// The streaming JSON scanner's verdicts, recorded by the differential test of commit
// 03c9e854c before the scanner was deleted (p passes, o the override field, k a key that is not
// plain, j not JSON). TestJSONCheckKeepsTheScannersVerdicts holds the one rule to them.
// The scanner is gone, so this file cannot be written again: change it only by hand, with
// the reason, never to make the rule pass.

// scannerCorpusVerdicts is each body of the scanner's corpora under 4 KiB, in order, with
// the scanner's verdict on it. The generated bodies are made from these.
var scannerCorpusVerdicts = []struct {
	body    string
	verdict byte
}{
	{"{\"_method\":\"DELETE\"}", 'o'},
	{"{\"a\":1,\"_method\":\"x\"}", 'o'},
	{"{\"_method\":1}", 'o'},
	{"{\"_Method\":1}", 'o'},
	{"\ufeff{\"_method\":1}", 'o'},
	{"{\"a\":{\"_method\":1}}", 'p'},
	{"[{\"_method\":1}]", 'p'},
	{"{\"a\":\"_method\"}", 'p'},
	{"{\"a\":[\"_method\"],\"b\":\"\\\"_method\\\"\"}", 'p'},
	{"{\"_methodx\":1}", 'p'},
	{"{\"_metho\":1}", 'p'},
	{"{\"\\u005fmethod\":1}", 'o'},
	{"{\"\\\\_method\":1}", 'p'},
	{"{\"_methöd\":1}", 'p'},
	{"{\"a\":[1,{\"b\":2}],\"_method\":null}", 'o'},
	{"{}", 'p'},
	{"\"_method\"", 'p'},
	{" { \"_method\" : 1 } ", 'o'},
	{"{\"a\\\"b\":1,\"_method\":2}", 'o'},
	{"{\"😀\":1}", 'p'},
	{"{\"_method\\u0000\":1}", 'k'},
	{"{\"a\":{\"b\":1,\"_method\":2}}", 'p'},
	{"{\"a\":[1,{\"b\":2,\"_method\":3}],\"c\":4}", 'p'},
	{"[1,{\"b\":2,\"_method\":3}]", 'p'},
	{"", 'p'},
	{" ", 'p'},
	{"\ufeff", 'p'},
	{"\ufeff \t\r\n", 'p'},
	{"0", 'p'},
	{"-0", 'p'},
	{"-0.0e+0", 'p'},
	{"1E-5", 'p'},
	{"12.5e10", 'p'},
	{"-1.5E+3", 'p'},
	{"\"\"", 'p'},
	{"true", 'p'},
	{" null ", 'p'},
	{"false", 'p'},
	{"[]", 'p'},
	{"[[],{}]", 'p'},
	{"[ 1 , 2 ]", 'p'},
	{"{\t\"a\"\r\n:\n[ true , false , null ] , \"_method\" : 0 }", 'o'},
	{"{\"a\":[true,false,null],\"b\":-1.5,\"c\":{\"d\":[]}}", 'p'},
	{"{\"a\":0,\"_method\":-0.5e-7}", 'o'},
	{"{\"_method\\u0000\":\"DELETE\"}", 'k'},
	{"{\"\\u0000_method\":\"DELETE\"}", 'k'},
	{"{\"_method\\u001f\":\"DELETE\"}", 'k'},
	{"{\"_method\\n\":\"DELETE\"}", 'k'},
	{"{\"a\":1,\"\\t_method\":\"DELETE\"}", 'k'},
	{"{\"_method\\ud800\":\"DELETE\"}", 'k'},
	{"{\"\\udbff_method\":\"DELETE\"}", 'k'},
	{"{\"_method\\udc00\":\"DELETE\"}", 'k'},
	{"{\"\\ud83d\\u0041\":1}", 'k'},
	{"{\"\\ud83d\\/\":1}", 'k'},
	{"{\"\\ud800\\ud800\":1}", 'k'},
	{"{\"\\ude00\\ud83d\":1}", 'k'},
	{"{\"\\ud83d\\ude00_method\":1}", 'p'},
	{"{\"\\uD83D\\uDE00\":1}", 'p'},
	{"{\"_method\\u007f\":1}", 'p'},
	{"{\"a\\\"\\/\\\\\":1}", 'p'},
	{"{\"a\":\"_method\\u0000\\ud800\"}", 'p'},
	{"{\"a\":{\"_method\\u0000\":1}}", 'p'},
	{"[{\"_method\\ud800\":1}]", 'p'},
	{"{\"\\u005fmethod\":\"DELETE\"}", 'o'},
	{"not json at all", 'j'},
	{"{\"a\":1", 'j'},
	{"{\"a\":1,}", 'j'},
	{"{_method:\"DELETE\"}", 'j'},
	{"{'_method':'DELETE'}", 'j'},
	{"[1,]", 'j'},
	{"[,1]", 'j'},
	{"{,}", 'j'},
	{"{\"a\" 1}", 'j'},
	{"{\"a\":}", 'j'},
	{"{\"a\"::1}", 'j'},
	{"{\"a\":1 \"b\":2}", 'j'},
	{"[1 2]", 'j'},
	{"{\"a\",1}", 'j'},
	{"[1:2]", 'j'},
	{"{1:2}", 'j'},
	{"}", 'j'},
	{"]", 'j'},
	{",", 'j'},
	{":", 'j'},
	{"{]", 'j'},
	{"[}", 'j'},
	{"{\"a\":[1,2}", 'j'},
	{"{\"a\":\"b\"]", 'j'},
	{"[", 'j'},
	{"{", 'j'},
	{"{\"a\"", 'j'},
	{"{\"a\":", 'j'},
	{"\"abc", 'j'},
	{"[\"a", 'j'},
	{"-", 'j'},
	{"-a", 'j'},
	{"1.", 'j'},
	{"1.e5", 'j'},
	{".5", 'j'},
	{"1e", 'j'},
	{"1e+", 'j'},
	{"+1", 'j'},
	{"[01]", 'j'},
	{"[-01]", 'j'},
	{"[0x1]", 'j'},
	{"[1.5.2]", 'j'},
	{"[1e5e5]", 'j'},
	{"[--1]", 'j'},
	{"[Infinity]", 'j'},
	{"[NaN]", 'j'},
	{"tru", 'j'},
	{"nul", 'j'},
	{"fals", 'j'},
	{"True", 'j'},
	{"[nulll]", 'j'},
	{"[tRue]", 'j'},
	{"[undefined]", 'j'},
	{"\"\\x\"", 'j'},
	{"\"\\u12g4\"", 'j'},
	{"\"\\u12\"", 'j'},
	{"\"\\'\"", 'j'},
	{"{\"a\\x\":1}", 'j'},
	{"{\"\\u00zz\":1}", 'j'},
	{"[\"\\U0041\"]", 'j'},
	{"{\u00a0\"a\":1}", 'j'},
	{"{\"a\":\u3000 1}", 'j'},
	{"[1,\u00a0 2]", 'j'},
	{"{\"a\":1}\n{\"b\":2}", 'p'},
	{"{\"a\":1} {\"_method\":\"DELETE\"}", 'o'},
	{"1 2 \"x\" [3] true null", 'p'},
	{"{}{}", 'j'},
	{"{\"a\":1} x", 'j'},
	{"{\"a\":1},{\"b\":2}", 'j'},
	{"{\"a\":1}}", 'j'},
	{"\u00a0", 'j'},
	{" \u00a0 ", 'j'},
	{"{\"a\":1}\u00a0", 'j'},
	{"\ufeff\ufeff{}", 'j'},
	{"\xff\xfe{\x00}\x00", 'j'},
	{"{\"a\":\"\xff\"}", 'j'},
	{"{\"a\":\"\xc0\xaf\"}", 'j'},
	{"{\"a\":\"\xed\xa0\x80\"}", 'j'},
	{"{\"a\":\"\xe2\x82", 'j'},
	{"{\"a\":\"x\ty\"}", 'j'},
	{"{\"a\":\"naïve 😀\"}", 'p'},
}

// scannerGeneratedDigest is the SHA-256 of the 20000 bodies generated from the corpus above
// (generatedJSONBodies, seed 20261202), each prefixed with its length.
const scannerGeneratedDigest = "86049edb36287e703e1a6b91aaec9aa6b672eb6bfb0d62568038a73989c7fa49"

// scannerGeneratedVerdicts is the scanner's verdict on each of those bodies, in order.
const scannerGeneratedVerdicts = "" +
	"pjjjjjjppjjkpjjjjjjjjpjjpjjkojjjjpjpkpojjjpjjjjjjjkjjjjjjjojjjjkjkkokojpjjpjjjjjjojjjjjjjjjjjjjjjjpj" +
	"jpjpkjjjjpjjpppkjjkjojjjpkojjjjjjpkooojpjjooojjjjjjpjjkjjjjjpjjjjjpjjjkjkjjjpjjjjjjojjjjjjjjjpjjpjjj" +
	"kkkjjkjjpjpjjjjjjjpjpjjpkpjpjjpjjkjpjjjjjjppjpjjjjjjjpjjjjjppjkjjjpopjjjppjjkjkjjjjpjjjpjjpjjjjjjjjj" +
	"jjjojpjpojjppjjjjjojpjpjjjjpjojjjjokjkpjjjjjpjkjjjjjpjjokjpjjopjkojkjjkjjjjpjkjojojjjjjjjpjjjpjppjjk" +
	"pjjjopkjjojjjjopjjojpjjojkjoopjjjjkjjjjpkjjpjjjjpjjjjjkkjjjjjokjjjjjjjjpjjjjjjjjjjjjjjjjojpjjjjojpjj" +
	"jjjjjjpjjjjkjjjpjpjjpjjjojjopjjjjjjopjjpopjopjjjjpkjjjjpjpjkkjjjjjkjjoppjjpojjojpjjjjjjpjjjjpkjjjjjj" +
	"jpjjjjjjjkjpjjjkjjkjpjjjjjppjpkjokopjpppkjoojjjpjjjjjjpjppjjjjjjjojjjjpjjpojkpjjjjjjjjjpjojpjjjjjkpj" +
	"jjjjjpjpojpjpjjjjojjkjjppojkkokjjjkjjjpjkjjjjjojjjjjjoojopjjjjjpjjjppjjpjjjjpjjjjokpojpjpjjjjjjjjojj" +
	"jjkjppjjkkjpkjojjpjjjjkkjjjjjjpkjjojjkpjpjpjppjkjjjjppjjjpjpjjjjjojojjpjjppjpjjjjjpkjkpjpjjjpjjojjpp" +
	"kjjjjkjjpjojojjjjjjjjopjkpjjjjjjpkojjjjkpjpjojjjjjjjkjkjjjjpjkjpjjjjkojjpjjjpojjjjopokjjjjjpppokppkj" +
	"jpjjpjjppjjjjpjjjojjjkjjjjpjjpjjjjpjokpjjkjjpjjpjpkjjjppjjjjjppjjjjopjjjjjjppjjjppjjjjjjkjjppojjjjjj" +
	"kjjjjojjjjppjojjjjjjjjpjjjjpjokojjjjkjjjjojjpjjpojjkjjopjjpjpkpppjjjjjjjjjpjjjjjjkjjkppjjkjjjjpjjpjj" +
	"kjojjjjjjjpjjjjojjopjjjjjjjjjjjpjjjjjojjjjjjojjjjjkjjjjjjkjjpjjjkjjjjjjpjjjkpjjjojjkjjjjkppjkjpopjjj" +
	"jjjjjjoppjjjjjkjjjjjjjojjpppjpjjppojjppjjjjjjjjjjkpjjjjjpjkpjjjjjkjjjppjjjjjpopkpjjjpjjjjjjpjjojjopj" +
	"kjpjjjjjpjjjpjjojpjjjjjjjjjjjjjpjoppjojjjjjjjjjppjpjjojjjjjkjojjjjjjpjjojjopjokojpjjjjjjjjpjjjpppjjj" +
	"jjpjjjjjppjopjjjjojpjjpjjjjjjjjkjkjjjjjkppjkjjkppkpkjjjojpjjojjjjjjjkjjojjjkjjjjkjjjjpojkjjjjpjpjpjp" +
	"jjjpjjjjpjjjjjpjjjjpjjjjjjjjkpppppjjjpopjjjjjjpjpjjjpjpjjjpojjpjppjppojjjjpjjjjpjjpjpkjjjjpjjjjjjjjo" +
	"jjjkjjjjjpjppjjjpjjjjppjjjjpjjjjjoojjpjjjjkjpojkjjjpjjpkjjjjjkppojjppjpjjjjpjjjppjjjjpjppjjjjpjjkjpp" +
	"ppopkjjjjjjpjjojjjjjppjjjppjjjjjjjjjjpjopjjppkjjjpjojjjjjppkopjjpjkpppjjkjjjjopjjjjjkppjjjkjjkjpojjj" +
	"jjjjjpjjjjpjjpjjpjjpjjjojopjpjjkpjjjjjjjjjjkjjjppjjpkjkjjjjjppjjjkjkjjpjjojjjpkjjojppjjjpjpjpjjjjjjj" +
	"ojjppppjpjpjjjjjjkjojjjpjjpjjjjkjpjpjjjpjpjpjpjjpjjjjjojjjjjjjpjjjjjjokjjpjkjkjjjpjjpopjjjjjjkjjjojj" +
	"jjjpkjjpjjjjjpjjjkjjjjkjojjkjpojjjjpjjjjjjpkkjjjjjkjjjpkkjjjkojppkpjjjjpjpkojkjpjjkojjojjjpjpjjjjppj" +
	"oojjojjjpjpkpjjojjjpjjjjjjjojjjjjjkkjjkjjpojjpjjjjjjjjjjpppjjjjpjjjjjjjjjjppjjjkjjjjjojjjpjjojjoppjj" +
	"jjpjjjjjjjpjkjjjjjpkjjpjjpjpjjojjjppjjjpjjjpjjpjjjpjjjokjjjjojpjjjjojjppjjjjpjjpjpjjjkjkpkjjjjjjojjj" +
	"opjpjjjjjkjjjjjojjjojjjjkjjpjjjjkpkjpjojkjkjjjjjjkjjpjjjjookpjjjojjjjjjkpjjjjjjjjpjjjppjjjkjjjjjoppj" +
	"jjjjpjjpjojjjjpjjjjpjjppjpjjjjkpkjjjjjpjjjjopjjjjjkjjpjjpopkjjjpppjjkjjpjjokjkjjjjjjjjpjjjjpjjkjoojj" +
	"jjjjojjjjjpjjjppjjjpkjjjjjoojjpjjokjjjjjjjjjkopoojopjkppjkjjjjjjjpjjjjjjjpjjojpjjpkjpkjojjkjjkjjjppj" +
	"okjojpjojjkjjjjppkojjjkjjjjjjjjkjjjjpjpjjjjjjojppjjjjppjkjjkjpjjjpjpjjpjopjjjpjppjjjjjjojpjjjpjjjjpj" +
	"jppojjjjjjpojjjjkjjkppjjjpjjjjpjjjjpkpjokjjjpjjjjkjjjjjjpjpkjjjpjjjojjjkjjjppjjjjjjpjkjjjpkjjjopjkkj" +
	"jjpjjjjjjjjjpjjpjjjjjjjjjjjkjjkjjpjjjppjpjkjojpjjpojjjjojjjojjkjjjjojjpjjjjjjjjpjpjojojjkpjokojjpkjp" +
	"kjjjjjpjjjjjjppjppjjjpjjkjkjpjkjpjjjjjpjjpjjokjjkjoojjjjopjjoopjpjjjjjjjkjpppjjjjjjjojjjjojjkjojpjjj" +
	"jjjjjjjkjjkojjjpjjjpjojjkkjjjjjjojjjjjjpjjkjkpjjpojjjjjpjjjjpjjjjjoppjjopjpjojppjpkjjjjkkpjppjojpjjj" +
	"jjjjjopjjjjpjjjjjjjokjjjjjjjjjjojjjjkjjjpjojjjjjkjjjkjjojjjjpjjjjjppjjjjjkjjjjpjjjjjppokjojjkjojjjok" +
	"ojjjopjpkppjjjjojppjjjjjjokpojjpjjjkjopjjojjpjojpjpjjjjjjkjjjjpjpojojjjpjjjkjpjjpjojkpjoojjjojjppkjj" +
	"kjjjjpjjpjojjjjjjjpjjjojpjjjjjppjjjjkopjjpjpojpjkjjpjojjjjojjjjppjjpkjojojjpjjjjjjjojpjjjjjjjjjjjjjk" +
	"jjkjjjjpjjjjjjojpjjjjpjjjjopopjjjjoppjjkpjojjpkjjpjjjjjpjjjjjjkjpjjjopjoopppjjjjjjjjjkpjjjkpjjppjjjj" +
	"jjpjkjjpkjjopppjjjjjopjjjjjkojjpjjjjjjjjjppkjpjjkjpjjjpjpjjpjjojjjojjjjjppjjjjjpjjjjjjjjjjjpjpjpjjkj" +
	"jpkpjjjjjpjppjjpjjjjjjkojpppjkjjokojjpjkjjjojjjjjojpojjpjppkjjkjjjjjjjjjjjjjjpjjpjjjjppjpjjjjjjjjjjj" +
	"jjjjjjjjkpkpjpjjjjjjjjjpjjjjjjjojjppjjjjpjjpjjjjjojjjokpjjjkjokjjjkjpjjjpjkjjpjjjkjjjjppjjjjpjjjpjjj" +
	"jjjjpjpjpjjjjkjjpkjjojjjjpjjpppjjjpjkjjjjjjjpjjjjjkjojjpjjjjjjjjpjjjjjkjjjjjjkjjjjjjjjjjjpjpjjjpjjjj" +
	"jjjppoppjjkpjjjjjjpojjjjjjjjpopkjkojjjkjjojjjjjpojjojjjjookjpjkojojjjjppjjjjjkjjpjkjkjojppkjjjpjpjko" +
	"jkjjpjjjjjpojkjjjjopkjjjjojjkjpjjjjjojkjjjjopjkppppjjkojjojkjjjjpjjjjjojjpojjokjojjkjjkjjkppjjjkjjpp" +
	"jjjkpopjpjjjjojjkpkjjjjpjjpkjpjjpjjkpjjpjjjjjkjkjjjojjkjjjjojjpjjjkjjjpjjjjopjpjjjpojjjjjjjjjpojjpoo" +
	"jkjpjjojjpjjojjpojjjjjjojkjjjpjjjojjjjjpjjkpjjjjpjpjjjjjjjkppjjpjjjjjppppkpkjjpjjjkjjjjjpjojojppjjjk" +
	"pjjjjjjjjpjppjpjjjpjjoppjjjkpjpopjjopjjjjpjjpjppjjjjjjppjjjkjpjjjpjpjpjjjjjjpjjpjojopjjokkjjkjjjjjjo" +
	"jpojojjjjjkjjpjojppjjjjjjjjjjjjjjjppjjjpjpjjjjkppjjpjjoojjojjjjojjpojjpjjjjjjjjjjpjpjjpkpjojjjpkjjjj" +
	"kkppjpjjjpjjjjjjjjjojjjjjppjjjjjjjjpjjpjjjjpojjppjpjjpjjpjjpojjjpjjjjjojjpjjjjjjjjjpjjjjjjjjjjkpjjpj" +
	"jjppjopjpjojkpjjjjpjkojpjjpjkjpjjjjjopkkjppjokjjjoojppjjpjjjjjkjpppopjjkjjkjpkjjjjjjjjjjjjjjppjopjjj" +
	"ojjjoojjjjppjpjpjjkjojjppjpjojjjjjjjpjjppjjpjjpjjjjjjojkjjkjjjppjjjjjpjjpojpjpjpjjjjjjjjjkkkjjojojjp" +
	"kppjjjkjpjjjjjkojppjjppjjjpjpjjjojjpjjjjjjjpkpojjpjpkjjjjjjjjjjjjjjjjjjjjpjjpojjkjoppjjpjjjjjpjpjjjj" +
	"pppojjjjjpjjoojkjjjjjjjpjjjjjopjjpjkjjpjjjjjpjjjjojjjjjjpjpjjpjjjjjjpjjjjpjjkpjjjkjjpjjjjjjjjjkpjjjj" +
	"pkjjjjjjjjjjjjjjjkojjjpoppkojjjkjjjkjkjkkjjppjjjjjjkjpjpjjjojjjjpjjjjpjjjopjpjjjjjojjjjjjjjpjojjjjjj" +
	"ojjpkjjjjjojpjkjppjjjjkjjjjjojjjppjjppjjpjjjjjjjjjjkpjjjjpjjjpjpjjjjojjkjjpjjjjjjopkojkjjjpjojkjjpjj" +
	"jjjpojjpjjjjjjjjjjjjpjpjjojppjpjjjkpjjpjjjpkpojojjjjopjjjpjjjpjjpjjjjjjjjpjjjjjjjpjkjjjjjjjkjjpjkjjk" +
	"pjjojpjjpjjjjjjjjjjpjjpjokkppjjopjjjppjjjpjkjjjjjjjpjkjjjkjjjjppjpjjokjjpjpjojjjjjjjkkjpjopjpjpjjokj" +
	"jjjopjjjjjjpppjjjjjjjojjjpjpjojpppjjjjjjjkjjjjjjppojjppjjjjjkjjjjpjjoojjkojojjjopjjjpjjpojjjjjpjjkkj" +
	"kjkjjjjpjopjjkjojjjpokpjpojjjjjpppjjjjpkpjokjkjpjjpjjjpjpjpjkopjjpjjokjjjjjjjjjpjjjjjjjkjopjppjpjjjj" +
	"jjjjjjjkpjojjjjjjjjjpppkppojpjkojkjjjjjpjjjjojpkpojjjpkpjpjjjjjjjjjjjjjjjjpjkpjjpjjpjjjjpjjjjjjjpjjj" +
	"jjjjjjppojjjojjkjpjjjjjjpkjpjjjkpppjjpjjjjjjjjjpjjojjjjjppjkkjjjpokjjjpjjokppjjjjjjjjpjjjjojkoppjojo" +
	"jpjpjpjjjjjjjjjkjpojjjjjojkjpjoppjjpjjjpjjjkjopjjpjkjjjjjjppjjjoojjjpjojjpjpjjkjjjjjjpjjkjjppoojjjjj" +
	"jpjjjpjjjjjkjjjjpjjpjpjppjjpojjjjjjjpjjjjjpjjjjkjppjjjjjjjpjjjpjkjjojjjjojjjjjjjjjjjjjjkopjjjpjpjjjj" +
	"kjjpkjjjojjjpjjjjpjjjjjjpjpkjoopjjjjjjkjjjjjjjojjjjjjpjkjjjkjjpjjjjjjjjjpoopoppjjjjjojjjppjkjjpjjjjk" +
	"pjjjpjjjpojopjjjjpjjpjjjpjjjjjjjojjojpjjpjjjjjjjjpjkjppjjjjpkjjpjjjjjjjjkjjjpjjppjjjjjjjjjjpjjjjjjpo" +
	"kpjkjjpjojjjjpjjjjojpjjjojjpjojjoojkjjjjjjjjjjjokjjjjppjjojjjojkkjjjjjjkjjjjjkjjkkjojopjjppojjpjjjjj" +
	"jjjopojjkpojjjpjjjjojjjjjpojjjjpjjjjjpjjpojjppjjjjpjjookjkjkjjjjjjpjjjpjjjjjokjjjpjjjjpjppjjjojjjpjj" +
	"kjppjjjkpjjjjjjpjkjjjpjjpojjjkjjpjjjojjjjjjjjkjjojpjjjppjjjokojjjojjkjjjjojoojjjkjjpjjjpkjopjpjpkjjj" +
	"kojjpjkjjjpkjpjkjjkjjjjjkpjjjjppjjjjpjopjpojjjjjjjpjjojjjjjpjjkjjjjpjjpjpjjpkppjjjjpjkjjpjjkkjjjojjo" +
	"jjpjjpjjpkjjjjjjpjjjjjjjpppppjpjojpjjjjjjjjjpjokpjpjjpjjjjjpjjjojpojojppjjjjjjjkpjjjjjjjojjjjjjjjpjj" +
	"jjjpojjkkjjopkpjjjjjkojjjjpoojppjjjkjjpjjjjpjjojjjjjjjjpjjpjjpjjojjoopjpjjjjjjjjoojjojjpjjojjjjpjjoo" +
	"jpjpjjpjjjjjjjkjojjjjpjjjppjjkjjjppojjpjjpjjjjjjjjkkjjjjjjjjjjjkjjjpjkjjjjpjkjjpkjjjpjjjjjopjjpjjjjp" +
	"kjpjkpjjjjjojjjkpjjpjjjjojpjjjjojjjjjjjjjjjjjjjpjjjpjjjjjjjjjpjoojpjjjjjpjkjojpjpjojjjkjjjjjjjjpjjjj" +
	"jjjjppjpkpjjjjjojjpppkjjkjjjjjkppjjjjjjpjjjkjjpkjkpkpjjpjjjjjjjjpjjjojjjppjjjjpjojjjkkjkjpjjjpjjojjj" +
	"jojkjjjjjkjjpjjpjpkojjjjjjjojjjjjpjpkjjojjjjpjkjjpokkpjjopjkojjjjojjjjjjjojpjjpjkjppjjkjjjkjjjjjokjj" +
	"jjjjjpjjjpjjjpjjjjjjjjjjjjjjjjpojkjjpjjjjkpjjojjpjpjjpjpjjjjkjpjjoojjjpjjjpjjpjpjjjojjjokjjjppjjjjpp" +
	"pojkjjjjjjjjojjpjjkjjojjojjjjjjpjojjppjokjjjjjjjojojpjjjpjjjjjjojppjkppjkjjjjjjjjjppjpjjpjjjpjjjjjjp" +
	"jopjjjjjjjpjppjjojjjpppjkjkjjjjjjjjjpjjjjjjjjjjojjjpkojjjpjjjojpkppjjjjjpjjjjpjjjppjjjjkjjjpjjjjjjjj" +
	"jjkpojjjjojpopppjjpojpjjjpjjokjjjjjjjjjjkjpkjjjjkjjkjojjjooojjokjjjjjpjjjjjjjpjjjjjjjjjjppjjjjjjjjjj" +
	"jjkjjjjjjjjjjjjjjkpokpojjjjjjjjjjkjjppjjojjjjjjjjjppkjjjkjjjjjjjjjjpjkjjkjjjppjjjpjpjppjpjoojjkpjkjp" +
	"pjjjjjjjkjpjojjjjjjjkojpkpjpjjjjjjjjojjppjojpjkjjjjjpkjjjjpjpojjjopjjjjjjkppjjjjppjjjjpjpkpjjjpjjjjj" +
	"jjpojjjjjpjjjjjjppjjjkpjjjppjjjjjjojjjjjjojjpjkpjjkjjjpjjjjjjopjkpjjjpojjojpkpjpjkjjjojjjjojpjjpjjjk" +
	"jjjjjpjjjpjjpjjpjppjjpjpojjjjjjjjojjjjjpjjpjjjjojjpjjjpkojjjpjjjjpjjjjpjpjjjjjjjjkjjjpppjjjppjjjjjjj" +
	"jjjjjjojjjjopjjjjjojpjjjjjopjpjjjpjkojpjjkpjjjjjjjkjjjjojjjpjpjjjjjjpjjkkjjpjjojkjpjjjjjjjpjojkjojjj" +
	"jpjjjjjjjjjjjjjojjjpkjpojpjjjjjjjpjjpjkjjjpojjjpjjjopjpjjpkjjkjjjjjjjjjjjopjkpkpjjpkjjjjjjjjjkpjjjkj" +
	"pjjpjpjjjjjjjjjjjjjjppjkjppkjjjpjjjjojjpokjjjjjpjjjkjjjjppjjjjjppjjjjjopoojjjojjjjjjpjojjjjjjjkkjjpp" +
	"jjokpjjjjjjpjjjpjjjkkjjjjjjppjkjjjjjjpjjjjjjjjjjojjojjjjkkjjjjjjjpojjjjpjpojjojjjjjjkpppjjjjpjjkjjpp" +
	"pjpjpjjjojjjjjjkjpjkjjjjjjjpjjjpjjjjpjjpjjjjjjjjojpjoppjpkkjojjpjjjjjjjpjjjjjjjjoppjjjkjjpkjjjojjjpj" +
	"jppjjjjpppjppjjjjjjpjpjppjppkjjkjpjjkjokjjjpokjjpjkpjjppjjjjjjjpjjjjjopjjjpjjjjjjpjjpjppopjjjjjjjjjj" +
	"pjjkjjjjjpjjkpkjpjpjjjjjjkojjppjjjjpjpjpojjjjpjjjjjpjpjjjppjppppjjpjjjjjjojppjojjjpojjjjjjjjjpjjjppj" +
	"jjjjpjjjjokpojjjkpjjjjjjjjjpjkpjjjpojjjjjjpjojppjpjkkppjkjpjjjjjjjpjjkjjjjppjjjjpjjpjjjjpppjjokjkjjj" +
	"pjjjjjjpjjpjjjppjpkjjjpppjjkppjjjoojpjkjjjpjjojjjjjjjjjjjopjjjjjjjjjkjjojjpjppoojjjjjjjjpopjjjjjjjjp" +
	"jpjjkjjjojjjjjpjpjpjjjkoppjppjjjjkpjpjjjjjjpjjjjopojppjkjjkjjkpjoojjjpjjpjjjjjjjppjjjjjjkjjpojpjjpjj" +
	"pjjjjjkojjppjjjjjjjjjkojjkkjpjjjjjjjjjjokjjpojjjpjjpjjojjojjjojojpjpjjpkjppjjjjjjjjjjjpjjjppojjkjjpj" +
	"jjpjjkojjjjopjjjpjjpjjjjjkjjjjopkjjpjjjjjjjjpopppjjjjpjkojjjjjpjjjjjpjjjpkkoppjjjjkpjjpjjjjjjjjjjjjp" +
	"jjjpojpjjkpjjjjkkjppjpjpjjjjkkkppjpjoopjjkjjokpjjjjjjjkjjkjjjjjjjjjpojjjjpjjkjpjjjjjjjppjjjjjjojjjjj" +
	"jjjjopoojjkjjjokjjjjjjjjjjpjjopkpjjjppjjjjpjkjjjjkjjjpkjpjppjpjjjpjjjjjjkjpjjpkjpjpjjkpjjjjjjkkjojpp" +
	"opjjjopjjjjjjjpjjppjjjjjjppjjkjkjjjjjjpjjojjjjkkjjjjkokjjkkpjjjkpjjpkjjjjjjopjjojpjjjpjppppjkpkjjjkj" +
	"jjjjjjjjjjjpppjkpjkpjjjjjjjjjjjjpjjjjjjjjpjpjjkjjppjjoppjkjjjpjjjjojjjjjpjpjjjjjojjojjpjojjjjjopojjj" +
	"pjkpjjjjjjjppjjkoojjjpjpjjjjjjjppjkpjpjjpopjjjjjjjjjjkjpjjjpjjjjjjjjjjjjjpjjkjjjjjjpojppjojpjjjpjjjj" +
	"jjjjjpjjjpjjjjojkpjpjpjjjjjjokojpjkjpjjjjkjjpjjjjpjpjjjjjopjjpjjjjpjjjjjjjjjpjojpjjkjjjjkkjjjjjjoppp" +
	"jjkjjjppjjkjjjjjjjjpppjjkjkjjjpjjjkjjjpjjjjkjjpjjpjjjpjjpjjojjjjjjjoppjjjjpjkppjjjjjjkjjjjjjjpjpjjoj" +
	"jjjjjjjpjjjjjkjjjpjjjjjjjjojoojjkojpjjkjjjjjjkjjjjpjkpjjjjpjkjpojjpjkjjpjjjjpjoopkojjppkjjjjkjjppkjp" +
	"jkjojjpjjjjjpjpjpjjpjpjjjjjkjkpjjjjjoojjpjjjjpjjjjjjppjjjjpppjjjjpjjjjkjojpokjjjjjpjjjjpppjkjjjjkkkj" +
	"pkpjjjjjjjkjjjjjjjpjpjpjjojpjjpjkjjojjoojpjjojpjjppojjjjjjpkjjjjjjjppjjjjkjjpjkjpojjpjpkjjjpjjjjjjjj" +
	"jpjjjjjojojojojjjpjjkkpjjjojjjjjpjjpjojjjjjkppjpjpkpoojkojjjooopkpjjojjjjkjojjjjjjjjpjjjjkjpjjojjjjj" +
	"jjpjjjjjjjjpjjpjjkjjpjjjkjjpjkjojkpjjjpjjjjpjjjjpjjojjjjpjpjjpjjpjjojjjopjpjjjjpjjpjpkjjjjppjjojjppj" +
	"ojjpjjkkjjjjjjjjjjjjjjjkjojjjjjjjjjkjjjjjpjjjojjpojkpjjkkpjkjpkjojjjjjjjjjpjpjjpjpjpjjjojjpjjkppjpjj" +
	"jjjkjjjjoojkjjopjjoojjjjjkojkojjjjjjkjjjjppjjjjjjjjjjoojojpjjjjjojjjjpkjjjjjjjjojpjpojpkjpjjjkpjpkjj" +
	"pjpjkjjjjjjjjjjpjjjpokojjjjjopjpjkjjjkjjpjjjkpjjjjjppkpjkjpjpjjjjjjjopojjjjjopkkjjppjjjjjkppjjpjjjpj" +
	"jjjpjopjpkjpjjjjjjjjpjjojjjjjjjpojkjjjopppjpjjjjopjkjjjpojjjjjjjjjkjjjpjjpkopjpjjjjkjjojjjjjppjojjkj" +
	"pjjjpjpjjjppjjjjjjjjjjppjjjpjjjjjjojkjjjjpjjjpkjjjjjjjjkoojjjjjpjjjjjjjjkkjjjjjjjjjjjjjpojjjjppkjjpj" +
	"jjjjjjjjjjjjjjjjkjjjjjjjjjjjjjjjpjjojpjojpjpjjjjjjjpjpjopjojpjjpjpkppjpjjpjjjjjjjkjjjjjojjjjkjjjojjj" +
	"jjjjjjjjjjjjjjjjjpjjjpjjjpjkjjjjjjjjkjjjjjjkjjppjjjjjjpjjjkpjjkjpppjkpjjjjjjkpjjjjjkjjjjjjjpjpjpojjj" +
	"jjjjopkjjjjjjjjjjjjojjjjjjjjpjjpjpjppjjjpkkjjjkjjjjjojppjjkpkjjpjjjjkjjjjjjjjjjjjjopjjppjjopjjjpjjjo" +
	"jpjjjjjjjpjjjjjjpjjjpjkjjjjpjjjjjjkjpjoppjjjkjjjjjjkpjjpjjpjojjojjjjjjjkjjpppjpjjjjjpojjjjjjjpjjjjpp" +
	"jjjjjjjjjjjkjjkjjjkjjjjpjjojjkojjjkkjjkjpjjkjjjppjjjkojkpojjjjpjjjjpojjpjpkpjjkkjjjjjjjkjjkjjjpjjjjo" +
	"jjppjjjjjjjjojjjpjjojjkpjpjkpjpjkjjjjjjpjjpjjjjjjpjojpjpjjjjjpojjjjjjjkpjjjjkpjjkojjojjojppjojjjjjoj" +
	"pjpjjjjjjjkpjjjjjjojjjjjjkjjojjjjjjjjjjpjjjpjjjpjjjkpppkjjjjkjjpjjjpjpkjpppjpjpkkjjjjpjpjppppjpjjjjj" +
	"jjojjjkjjpjjjjjjoppjjjjjjppjjppjkjojjjpjjjjpjojoojjopjkjjppjjjjjkjjjjjjjjjjojjkjjooojjjjjjjpjppjkjjj" +
	"kpjjjjkjjjjjpjjjkppjjoppjjjjjjpjkkjjokpjjjpjjjjpjjjjpjojpjjppjjjpjpjjokjjjjjjjjjkkjpjpjpkpjpjkjjjojj" +
	"jjjojjjjjjjjjjjjjjjjjjjkjjjjpjjjjpjpjjpjpjjjpjjjpjjjjjjppjojjjojjjpjjpjjpjppkjpjpjjjkjjojpjjjjjpkjkp" +
	"kjjjpjjjjjjjjojjjjjojojkjkjjjjjokjjjopjkjjjjjjjjjjjjjjjjpjjojpkjjkjpjjjjjojjjpjjkppjppkjjpojkjjjpjjj" +
	"jjjjpjjpkjjpjojojojpjjjjjjojpppjjjjkpkjjjjjjjjjjjjpjjpjjjjjjjjjpjojjpjjjjpjjjjjjjkjjkojjjppjjpjjkjpj" +
	"jpjpjkjkjppjppjjjjjjjjjjjppjjpjjjjjjjjkjjjjkjjjjjjjpojkjkjjpjjjjjjkpjjpjjojjjjpjjjjpojjppjojjjpjjjjj" +
	"kppjpjpjpjpkjjjjjjojojjjppojjjpjojjpojjpjpjjjjkppjjkjjjjpkkjjkjjpjjkjjkjjjjjjjjppjjjjjjjpjjjpjkppojp" +
	"jpjpkjjpojjpopjkjjpppojjpjjjjjkjjkjjjjjpojkjkopjpkjpjpjjpojjjjkjkjjjojjpppjjjopjjpjjpojjjjjjjojkjjjj" +
	"kjkjjjpjkjppjjjjojjjjjojkppjjpjopojpjjojjjojpjjpjjjjpojpjpjjjjjkjjjjpjppjjjkpjpjokpjjjjjpkjjpjjpjjjj" +
	"jjjjjjjjjpkjjjjpjjjjppjkjpjpjjpjjppjjjpjkjppkjpjojjjjkjpoppjjjjjjjjjjppkjjjppjojkjjjppjjjjjppkpjojkj" +
	"jjojpojjjokjjjjpjpjjjjpjjjjjjjppjppkjpjkjjjpjjjjjjjjjkjjpjjjjppkppjojjjjpjjjpjjjjjjpjjkjjjkjpjjjjjpj" +
	"jjjjkjojkjjjjpjokjkjjjjjjjjjkpjjjjkkojjpkpjpojjjjkjjpjojjpjjkjjkjjkjppjjjjpjpjjjjjppjjjjpkjjjjjjjjjj" +
	"kjjjpojojjjjjjjjjjjjjopjjppjpjjjjkjjpjpkojkjpjjjjjpjjjpjjpjjjjjjjjjpojpjopjjjjpjjjjjjjjjjjjjojjjojjj" +
	"jjjjppkjjkjpjkojjjpjpjjjjkkojpopjjjojjpojpjppjojpjjpopjjjjjppjjkjjjojjjjjjjpjjpjjjkjjjjjpjjjjjkjpjjp" +
	"ojjkkpjjojjpjkjkjjojjkpjjjjjojjpjpkjpkpjjppjojjjkjjjjjjpjojjjpjpjpjpkjjojjjjjjojjjjjjjppjjjjojjjjjkj" +
	"jjpjppjjpjjkjpjjojjjjjpjjjpjjjjjkjpjjppjpkkkjjjojjjjojjpjpjjojjjpjjjjjjjjpjjjppjjpjpjjjjjjjojjjpopjj" +
	"jjjjojkjjpojjjjjjjpjpjjjjjjjjjjjjjjjjjjjjojjjpjjjjpjjjjkjjpjjjjjjjjjjpjjjojjojjpjjjjjjjpjjopkpjkjjjj" +
	"pjojjkjpjpjjjpjkjjjjopjpjjkjjjjjjkjpjjjkojpojjpjkjpjjjjjjjojjkjjjjjjkpkojjjjjojppjjkjjjpkkojjjjjjjjk" +
	"pkjojpjjjpjkjjpojjojpjjkjjjkjjppjpjopjpppjojjpojojpjjjjojjjpjjkjjjjkjjojkjjpjpopkjjpjjoppjjjjjjjpjoj" +
	"ojpjjppjjjjjjjojjjjjjpjoojojjjkjkjjjjjjjppjjjjjjjjjjkjpjjjjjjkjpjjjopjjjjpjpjjjjjjoojjpkjjjkjjpjjjjj" +
	"jppjjjpokjppjojjjkpjjjpjjjjojkjjjjjjjpjkkpjjjooppjpjjojjjjjjjjjojjpjjjjojjjpjppjppjojpjjjjkpjjjjjkjp" +
	"jjpjjjjpjpjjjpjkjkjjpjkkpjjkjpjpkjjkjjkkjpjjjjjjjjjjjjpojpkjjjjjooppjjpjjjjjjjjjjpjjjjojpjjpjpjjpjkj" +
	"jjjjjjkjjjjpjpjjjjkpkjjojpjjjojjjjjkjkjjjkjjjjpjjjkjjpjjjjjjjjjjkjjjjjpkjjjjjjjkkjjjjjjjjjkjkjjjpjoj" +
	"jjppjjjjjjjjjjjpjpkpjjjjppjjjjjjjpjjjjpjjjjjkjjkjpokoopjjpjojjjjpjkjjjjpjpopjjjjjojpjjkjjppjjpjojjjj" +
	"jjjokkjjkjjojjjjjpkjpjjjpjjjkjjpjjjojjjjjjjjjppjjjpjjpojjojjjpkojjjjjjppjjpjpjjjjjkjjjjjjpjppokpojjp" +
	"jjpjjoojjjjppjjjjkjpjjpjkjjjjjjjkjkjjppjkjkjkjjkkjjjjjjjjjjkojjkjpjpjpjjpjjojjjjjopjpjkjpjjjjkjjjjjj" +
	"jjpkjjjjjjpjojpjjjpjjojjjjjjjojppkjjjjpjjjjjjjjjjjjjpjjjjjjjkjppjjojpjjjjjpjjjjjjjjjjjppjjjppjjkkpjj" +
	"opjjjjjjkjojpjjkjjjjppjjjjjjjjjojopkjjjjpjjppjjjjjjkjjjjjjjjjjjjjjjjpjjjjppjpjjjpjjjpjjpjjjjjjjjjjpj" +
	"kjjjjjjjjjjppjppjjjjpojjpjpjjjjjjjjjpojjppookjjojjjkpjjojjkjjjpjjjjjjjkjjjkjjopjjkoojjjjjjjjpjjjpjkj" +
	"jjjkpjjjojjkjjkpjopjjppjjojjjkjjjjjjjkpokojjjjjpjpjjjjjjpjjjjjjjjjkpjjjoojjjpjojjpjjjjjjjjjpkkjopjjp" +
	"jkppjjppjopjjjjkjpppjjjpjkkojkppjjjjojjjjjjjkjjkkjjjjjjjjjpppjjkjjjjkkjojjjjojpjjjjjpjjjkopjjojpjjpj" +
	"jjjjjkpkjjjojjjjpjjjjjkjjjkjjjpjjjjjopjjojjjjojjkjppjjjjjjjjpjjpjjjjojjkjjjjkjjjjjjjpjjjjjpjjpjjpjjp" +
	"jjjpjjjjjjjjjjjjkojjjpojojjojjjpjpkjjjpjjjkjjpjjjkpjjjjjpjjpppjjjjkojjojjpojpjjjjopjjjkjjjkjjjjojjjj" +
	"pjjjjjjjjjjkjjkjjjjjjppjjjjjjjjojjjjjpjjjjjjjjjjjjjjokjkpjpjjjjjpkjjjpjjjpjjpojjppkjjjpjjkpjpjpjpjpj" +
	"jjkkjpjpjjjjjjjjjopjjjjjpjojpjjjjjpjjkjjjkjpjjjkjppojjppjkjjjojjjjjjjpjpjjjjpjjjjojoopjjjjjjjjjjjojp" +
	"kjjkpjjjpjkpjpjjjojkpojjjpjjjjjjjppjjjjpjopjjpkjjjjjpjjpjjjppjjjjjjkjjjjjojjjjpjjjjopjkjpjpjjpjokjpp" +
	"jjpjjkjjjpjpjjkpjjjjjjjjjopppjjpjjokjkojjjjojjjkkjjjjjkpjjjjkjkjjpjojojjkjjjjojjpjjjjjpjjjpojjoppjjk" +
	"jjjpjjjjjjpjjjjjoojjjojjkjppjppjpjjppjjjkppjjpjjjpjjjkjjkjopjjjkjjjjjpjjpjpjkjojjpppjkkjojjjjokjjjjj" +
	"jjjjpjjpjjjjjjpjjojjjjjkpkjkpojjpjpkjjkpjopjjjoojpjjjpjojjpjpjjjpjjjjjjpjjjpjjpjjjpkkjjojjpjkjkjjjjj" +
	"jkjjojpojjjojpkppjjjjjppjjpookjjpjjjjjpjjpjjjjjjjjkjjjjjjpjjjpjjjjjjopojopojjjjjjjjjjjjjjjjkkokpjjoo" +
	"jjjjjjkjjjjjjpjkjjjpjjjjjpjjpjjjoopjjjjkpppjojjpjjjjjpjjjkjjjjjjpkjppjkpojjjjjjjppjjjjpjkpjkjjpjjjjk" +
	"kpjjokjjjpojkopjpjoppjjjojjkjkjjjjpjjpjjojjppjjpjjjkjjjjjjkjjjjjpppjjjjjjjpojjjjjjppjojpjpjojjjjpjpj" +
	"ojjjojjjpjpkjjjjppjjjjjjjjjjjpjjjpjjjppjjpjjjpjjjpjjjjjppjjjjjpjojjjjjjjpkpkjjjojjpjkjkkjpppjjjjjopj" +
	"jjpjjjjjojjjpjjjjpjjojjjopjjjjojjjjjjjppjkpjpjpjpkjjjjjjjjojjpjjjjjjkjjjjpjjpojpjkjpjjpjpojjjjjjjjjj" +
	"opkojkjkjjppjjjjppjpjjjppjjjjjpkpojpjjjjjpjjjjkjjjopjojjjjjjjjpjjjjjopjjjjjojjjjpppoojjjjpppjjjpjjjk" +
	"jjjpojjpkjjjjjkjjjjjjojjjjpjjpjjjjppjokpjpjpjjjjoojjojpjjpjkjjjjojjookkkjkjkjojjjjjppkjpjoojopjpjppp" +
	"jjkjjjjjjjkjjjpjpjjjpjojjjjpkpjpjkjjkjjjjjjjojopojjjjjpkpjjjjjjjpkjjjpjpjjpjojopjjjojjjjjkpjjjjjjppj" +
	"kojkjjpjjjjpjppjjjjjojpjjjpjjjjpjjjpjjppkjpjjjjjjjjjjjjjpjjjojojkjjjjjjojopjpjjjjkjjjkjpkjjjjjjkpjjo" +
	"jopjjjjpjjjjpjjpkjjjjjkkpjjjjjpkjpjpjjpjjjjjjjjjjjppjjjpjjpjpjjjjkjpjjjpjkjjjjjjjjjjjjjkjjjpojjjopjj" +
	"jkjjjjjjjjjjpjjkjpjjjkpkjjpjjjpjjjjjjjjojjojjjjjkjjpkjjjpjkjopjkpjjkjjjjjjpjjpjjjjjojjopkjjpjjjpjjop" +
	"jjjjjjpojjjjkjjjjjjpjjjpjjjjjjjjjojjjjjjjjojojjjjpjjjkjjjojjjjkppjpjpjpjjjjjjpjjjpjjjjookpppojjpkjjj" +
	"jpojppjjjpojpjjjojjjjopjpjjjjojjjpjpjokojjjjjjjjjjojjjjpppjjkojjjkjkjjjjjjjjjpjjjokkppjjkjojjjjjkjpj" +
	"jpjjoojpkpkjjpjjjjjkjjpjpjjjjkojpjpjjjjkjjppjjkjjpjpjpjjjjjjjjjpjjkjjjjjjjjjjjpjjjjjojjppjkjjjpjjjpp" +
	"jjkpjojojjjojjjjkjjjjjookjjjjjpjjpjjpjjjjpjppjjpjjjjjjjjkpjojkpjjjjjjojkjjjjjjjjjojpkjjjjpjjjpjjjpjj" +
	"ppkjpjjjjjjjjjjjjjppjjjpjjjojjpjjjjpjjjjjjkjjjjjjpjjjjpjjjjojjjjkppjojjjjpjpjjjjjjjjjppkjkjjjjjpjjjj" +
	"jjjopjjjjpjjpppjjjjkjkjjkokpjjkpjjjjjpoppjjjpjjpjjjjjpjjojojppjjkjjjjkpjjjjjjjopjjjpjkjojppjjjopjopp" +
	"jjjjjjjkjpjjpojjjjpjkkjjjjkjkjjjjjjppjjjjjjjjjjjkjjjjojpjpjkjjkjjjjpjjjjjjjjjjkjjjjkpjjjkkjjpojpjjjp" +
	"jjjjppjjjjjjojjjjjjjpjjjjjjjokjjjjjjjkjjjjkjjjppjjjpjjjjjjpjjjjjojjjjjjpjjojjjjpjjjjjjkjjjjkjjkkojjj" +
	"jjjjjjjjjjjppjjjjjjjjjjpkjjpjkjjjjpkpjpkjjjpjjojjjjojjjjjjjpjpjjjjpjpjpppjojjjjjokojjjkppjjjjpjpjjpj" +
	"jpjjjjjjjjjjjjojjpkpjjpjppjjojkjpjpjkjjjjjjpjpkjjjjpjjpjjopjojjjjjjpopojjjjjjjppjkpjoojjpjjppjjjjpjp" +
	"pjpjojjjjjjpppjjkkjjjjpkjjjjpjjjjjpjjpjjpkpjjjjjjpkjpojjojjjjpjjjjjopjjpjjjkjjojkpjjjjjjojjjjpjjpjjp" +
	"jjpjjjjpjjjpppjoppjjjjpjjojjjpjpjjjjjpjjojojjjkkjpkjpjkpppjjpjjkjojjjjpjjjojjjjokkpjpjkjjkpojjpjkjpp" +
	"jjjpjjjpjjjojjjjjppjjjkjjpjjkjpjkokjjpjpjjkjjjopojkjjjjjpjkjopjppjjjjjjkjjkjjkjjjjppjjjjjjjjopojjjjj" +
	"pkjkjjojjpjjpopjjjpjjjjjjjjjpjjjjjjjjjjpjjjjjopjojjpppkjjjjjkjjpjjpjjjpjjpkjpjjojjpjopjjpoopjpjjjjjj" +
	"jpjjjjjjpjpppjppkjjjpjppjojjjjjojjkjjjjjjkpjjjjjjjjjjjjkjpjjjjjpjkjpjopjjojjjjjpjppjjpjkjojjooojjojj" +
	"jjpojopjpjjjjjjpjpjjkkojjjjkkjojojjjjjjjojjkjpjjjjkjkjppjpjpojjjjjppjkjjjjjjjjkkjjpjjpjjjkojpjjjjjjj" +
	"poojojjjjjjjjjjkjjjojjjpjjjjpjjpjjkpjjppjpjjojjjpjjjjkjjpjojjjjjojpjjjjjjkjjkkkjjjjjjpjjkjojpppjjjoj" +
	"jjkjppjjjkpjjpjppppkjpjjkjjjjjpojjpkjojkjjjjjjjjjjjjjjjkjppjjjpjjjjjkjjjjjjjjpjjjjkjjjojkojjpjpjjpjp" +
	"pjjjjjopppjjjkpjpjjjkjpjjpjjjjoopjpojppjjpjojjpjjjpjjjjpjjkjpojjjjjjjjjpjppjojpjjjojjjjjjjjjjpjpjjpj" +
	"kpjjjjjjpjjjjjjjjjjjjjjjjpjjpopjkjjpjjpjjjjojjjjjjjjjpjjjjjjjjjjjjjjjjpjppppjojjjjoppjjjpjkjjpjjkppj" +
	"jjjpjpjkjjjjjojjjjjjjjjjkkojjjjjjjjjjjjjjpkoojjppppjjojopjjojpjjjojjkpjjjpjjjjojkjpjjjpojojjpjjjjjjj" +
	"pkjjjjjjkjjjjjjjkjjjjoojpojjjppjjpjjjpkjjjjjjjjkjokkjjjjjjjpjjojojjpjjjokpjjjjjpjjjppjjjppjjjjjjojjo" +
	"jkjjojpjjkjppjjjjjjpjjjkpkpkjjopjjpjjjjoppjkjjkpojppjjjjjojppjpjpppjjjkjkjjpjpjjjjjjkjjjjjjjjjjjjppj" +
	"jjpjpjpkpjjjjkpjjpjjjkjjjjkjjjjjjpjjopjkjpjpojjpjjjjjjjjjjkjjjjjpjjpoopjjppojjjjjkkjjjjpjoojopjpjjpj" +
	"jjpjpjopjjjjkjkjjjopojjjkjojpjjpkjjjjjjjjjjpkjjjjjkpjjkkjkjjkpjjkjpjjjjjjkjjjjojjjjjjpojjjpojjpjpjjj" +
	"jjjjpjjjjjjpjpojojjjjjjjjjjpjjjjjojojjjjkjppjjjpjjjpjjjojpkjjjjpjjjpjjkjjjjjjjojjppjjkkjjjojjojjkpjj" +
	"pppjpkjjojkjpjoojjjjjjpjjjjjjjjjjjpojjjjpjjjjjjjpjjjjjjjjjopjjjjjjppjjjjjkjjjpjjojjjjjjppjjjjjojjjjj" +
	"jjjjjjjpjjjjkkjjpojokjjjjpojjjjjjjpjpjjjjjjkjjpojjooppjpjjojjppjjjjpjjjjpjjjjjjjjjjjjjkkjjjjjjjppjjp" +
	"jjjjpojppkjkjpjjjpjojjopjjojjjojpjjjjjpkjjjpjjjkjjjpjjjjjpjpkjjjjjjjjjjjpjkjjjjjjjpjojjjpjjkjjjjjjjj" +
	"jjkjjjojjjjjjjjjjojjjjjjjjjppjpjjkpjjopjjjjjjpppjjpjjjppjjjjopjppjjkjjjojjjpjpkkkjpjojjjjpkojjpjjjjp" +
	"pkkjjjpjjjjjppjkkjjpkjpppjjjjjjkjkjpjjjjkjjjojjjkjjjjjjjjjjpjkjjjjjpojkjojjjjjjjjppjojjojjpjojjppjjp" +
	"jjjjjjjjjojkjkjjjjjokjppjjjjjjkjjjjjkkjjkjjjjjpjkjojojjjjjojjjkjjpjjpjjjjpjpjjjjjoopjjpopokjjjjjjppo" +
	"jjjojjpjkojpjpjjpjjjjjjojjjkjjpjjjjpjjppjjjjjjjojjjjjjokjjojjjjpjpjjjjjjjjjjpjkojjjkpojpjjjjojojjjjk"
