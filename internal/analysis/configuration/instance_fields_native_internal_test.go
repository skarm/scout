//go:build !coreonly && cgo

package configuration

import "testing"

func TestFieldWriteScope(t *testing.T) {
	for _, tc := range []struct {
		name, dict, body, extra string
		unknown                 bool
	}{
		{"fresh", "Object.create(null)", "this.data[key]=[];", "", false},
		{"grouping", "Object.create(null)", "this.data[key]=[]; delete (this.data)[key]", "", false},
		{"typed", "Object.create(null)", "(this.data!)[key]=[]; delete (this.data as any)[key]", "", false},
		{"own dictionary only", "{}", "this.data[key]=[];", "", true},
		{"alternative", "flag?Object.create(null):other", "this.data[key]=[];", "", true},
		{"overwritten", "Object.create(null)", "this.data=other;this.data[key]=[];", "", true},
		{"computed replacement", "Object.create(null)", "this.data[key]=[];", "instance[key]=other;", true},
		{"assigned", "Object.create(null)", "this.data[key]=[];", "Object.assign(instance,{data:other});", true},
		{"escape", "Object.create(null)", "this.data[key]=[];", "publish(instance);", true},
		{"escaped field", "Object.create(null)", "this.data[key]=[];save(this.data as any)", "", true},
		{"returned", "Object.create(null)", "this.data[key]=[];return this", "", true},
		{"borrowed", "Object.create(null)", "this.data[key]=[];", "Bucket.prototype.write.call(other,key)", true},
		{"detached", "Object.create(null)", "this.data[key]=[];", "const use=instance.write;", true},
		{"duplicate", "Object.create(null); data=other", "this.data[key]=[];", "", true},
		{"computed", "Object.create(null); [key]=other", "this.data[key]=[];", "", true},
		{"alternate creator", "Object.create(null)", "this.data[key]=[];", "Object.create=replace;", true},
		{"shadowed keys", "Object.create(null)", "this.data[key]=[];Object.keys(this.data)", "Object.keys=replace;", true},
		{"replaced through wrapper", "Object.create(null)", "this.data[key]=[]; (this.data as any)=other;", "", true},
		{"changed element", "Object.create(null)", "this.data[key]=items;", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, receiver := mutationScript(t, "class Bucket { data="+tc.dict+"; write(key){"+tc.body+"} } const instance=new Bucket(); instance.write(key); "+tc.extra+";Math.max(1,2)")
			if changed := s.overridden(receiver, "max"); changed != tc.unknown {
				t.Fatalf("override=%v, expected %v", changed, tc.unknown)
			}
		})
	}
}
