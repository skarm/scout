//go:build !coreonly && cgo

package configuration

import "testing"

func TestCapturedInitialization(t *testing.T) {
	const read = "return items.some(x=>value.includes(x));"
	for _, tc := range []struct {
		body     string
		definite bool
	}{
		{"let value:string; value=build();" + read, true},
		{"let value; try{ value=build() }catch(e){throw e}" + read, true},
		{"let value; try{ value=build() }catch{return false}" + read, true},
		{"let value; try{ value=build() }catch{}" + read, false},
		{"let value; try{value=a+b}finally{" + read + "}", false},
		{"let value; try{ value=a+b }catch{}" + read, false},
		{"let value; if(flag)value=build();" + read, false},
		{"let value; value=build(); value=other;" + read, false},
		{"let value; do{value=build()}while(flag);" + read, false},
		{"let value; const f=()=>value.includes('a'); value=build(); f()", false},
		{"let value; value=build(); function f(){return value.includes('a')} f()", false},
		{"var value; value=build();" + read, false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			s, _ := mutationScript(t, "function outer(){"+tc.body+"}")
			var use *jsNode
			for _, call := range s.calls {
				fn := call.Child("function")
				if s.text(fn.Child("property")) == "includes" {
					use = fn.Child("object")
				}
			}
			if use == nil {
				t.Fatal("missing captured use")
			}
			defs, ok := s.definitions(use)
			definite := ok && len(defs) == 1 && defs[0] != nil
			if definite != tc.definite {
				t.Fatalf("definite=%t, definitions=%d, ok=%t", definite, len(defs), ok)
			}
		})
	}
}
