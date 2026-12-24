//go:build !coreonly && cgo

package configuration

import "testing"

func TestReadPromiseBinding(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{`const out=new Promise((yes,no)=>fs.readFile(fd,(e,data)=>e?no(e):yes(data)))`, "buffer"},
		{`const out=new Promise<string>((a,b)=>{fs.readFile(fd,{encoding:"utf8"},(err,d)=>{if(err){b(err)}else{a(d)}})})`, "string"},
		{`const out=new Promise<string>((a,b)=>fs.readFile(fd,(err,d)=>err?b(err):a(d)))`, "buffer"},
		{`const out=new Promise((ok,fail)=>read(fd,"utf8",function(err,value){return err?fail(err):ok(value)}))`, "string"},
		{`const out=new Promise((a,b)=>fs.readFile(fd,(err,d)=>err?a(err):b(d)))`, ""},
		{`const out=new Promise((a,b)=>fs.readFile(fd,(err,a)=>err?b(err):a(a)))`, ""},
		{`const out=new Promise((a,b)=>fs.readFile(fd,(err,d)=>err?b(err):a(other)))`, ""},
		{`const out=new Promise((a,b)=>{a("other");fs.readFile(fd,(err,d)=>err?b(err):a(d))})`, ""},
		{`const out=new Promise((a,b)=>fs.readFile(choose(a),(err,d)=>err?b(err):a(d)))`, ""},
		{`const out=new Promise((a,b)=>fs.readFile(fd,(err,d)=>err?b(err):(a("x"),a(d))))`, ""},
		{`const out=new Promise((a,b)=>fake.readFile(fd,(err,d)=>err?b(err):a(d)))`, ""},
		{`const Promise=custom;const out=new Promise((a,b)=>fs.readFile(fd,(err,d)=>err?b(err):a(d)))`, ""},
		{`fs.readFile=custom;const out=new Promise((a,b)=>fs.readFile(fd,(err,d)=>err?b(err):a(d)))`, ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s, _ := mutationScript(t, `import fs,{readFile as read} from "node:fs";`+tc.code)
			node := s.scopes[s.root].values["out"]
			if node == nil {
				t.Fatal("missing promise")
			}
			if got := s.readPromise(node); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
