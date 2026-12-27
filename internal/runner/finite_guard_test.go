package runner

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// fillFloats sets every float reachable from v (fields, slice and array
// elements, map values, pointees) to f.
func fillFloats(v reflect.Value, f float64, depth int) {
	if depth > 6 {
		return
	}
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		if v.CanSet() {
			v.SetFloat(f)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillFloats(v.Field(i), f, depth+1)
			}
		}
	case reflect.Pointer:
		if v.CanSet() {
			p := reflect.New(v.Type().Elem())
			fillFloats(p.Elem(), f, depth+1)
			v.Set(p)
		}
	case reflect.Slice:
		if v.CanSet() {
			s := reflect.MakeSlice(v.Type(), 1, 1)
			fillFloats(s.Index(0), f, depth+1)
			v.Set(s)
		}
	case reflect.Array:
		for i := range v.Len() {
			fillFloats(v.Index(i), f, depth+1)
		}
	case reflect.Map:
		if v.CanSet() {
			m := reflect.MakeMap(v.Type())
			k := reflect.New(v.Type().Key()).Elem()
			e := reflect.New(v.Type().Elem()).Elem()
			fillFloats(e, f, depth+1)
			m.SetMapIndex(k, e)
			v.Set(m)
		}
	}
}

// ingestFinite fills every float of model type sample with f, runs it through
// the ingestion boundary and checks the invariant: whatever a collector returns,
// the result can be encoded, and a result that held a NaN or Inf is not passed on
// as data but reported as an error (an unverified check).
func ingestFinite(t testing.TB, sample any, f float64) {
	t.Helper()
	typ := reflect.TypeOf(sample)
	ptr := reflect.New(typ)
	fillFloats(ptr.Elem(), f, 0)
	_, held := source.FirstNonFinite(ptr.Interface())
	if nonFinite := math.IsNaN(f) || math.IsInf(f, 0); held && !nonFinite {
		t.Fatalf("%s: FirstNonFinite reports a non-finite number for %v", typ.Name(), f)
	}
	res := sanitizeResult(Result{Name: "guard", Data: ptr.Interface()})
	if _, still := source.FirstNonFinite(res.Data); still {
		t.Fatalf("%s: a non-finite number passed the ingestion boundary (%v)", typ.Name(), f)
	}
	if _, err := json.Marshal(res.Data); err != nil {
		t.Fatalf("%s: result not encodable after ingestion: %v", typ.Name(), err)
	}
	if held {
		if res.Data != nil || res.Err == nil || !strings.Contains(res.Err.Error(), "non-finite") {
			t.Fatalf("%s: want dropped data and an error, got data=%v err=%v", typ.Name(), res.Data, res.Err)
		}
	}
}

// TestIngestion_EveryModelTypeIsFinite is the property test: for every model
// type, every float set to NaN, +Inf and -Inf still gives a result that encodes.
func TestIngestion_EveryModelTypeIsFinite(t *testing.T) {
	for _, sample := range modelRegistry {
		typ := reflect.TypeOf(sample)
		t.Run(typ.Name(), func(t *testing.T) {
			for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
				ingestFinite(t, sample, f)
			}
		})
	}
}

// FuzzIngestionFinite is the same property over arbitrary float bit patterns.
func FuzzIngestionFinite(f *testing.F) {
	f.Add(uint16(0), math.Float64bits(math.NaN()))
	f.Add(uint16(7), math.Float64bits(math.Inf(1)))
	f.Add(uint16(9), math.Float64bits(math.Inf(-1)))
	f.Add(uint16(3), math.Float64bits(1.5))
	f.Fuzz(func(t *testing.T, i uint16, bits uint64) {
		ingestFinite(t, modelRegistry[int(i)%len(modelRegistry)], math.Float64frombits(bits))
	})
}

var errProbe = errors.New("probe failed")

type finiteProbe struct {
	Name string
	V    float64
	List []float64
}

// TestRunAll_NonFiniteResultIsUnverified: a collector that returns a NaN or Inf
// reaches analysis as an error, not as data and not as a measured 0.
func TestRunAll_NonFiniteResultIsUnverified(t *testing.T) {
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		r := runOneCollector(t, &finiteProbe{Name: "x", List: []float64{1, bad}}, nil)
		if r.Data != nil || r.Err == nil || !strings.Contains(r.Err.Error(), "List[]") {
			t.Fatalf("%v: got data=%v err=%v", bad, r.Data, r.Err)
		}
	}
}

// TestRunAll_FiniteResultUnchanged is the does-not-fire case: zero, negative and
// huge finite numbers pass untouched.
func TestRunAll_FiniteResultUnchanged(t *testing.T) {
	in := &finiteProbe{Name: "x", V: -273.15, List: []float64{0, math.MaxFloat64, math.SmallestNonzeroFloat64}}
	want, _ := json.Marshal(in)
	r := runOneCollector(t, in, nil)
	got, _ := json.Marshal(r.Data)
	if r.Err != nil || string(got) != string(want) {
		t.Fatalf("got %s err=%v, want %s", got, r.Err, want)
	}
}

// TestRunAll_NonFiniteKeepsCollectorError: an error the collector returned with
// the data is kept in the chain.
func TestRunAll_NonFiniteKeepsCollectorError(t *testing.T) {
	r := runOneCollector(t, &finiteProbe{V: math.NaN()}, errProbe)
	if r.Data != nil || !errors.Is(r.Err, errProbe) {
		t.Fatalf("got data=%v err=%v", r.Data, r.Err)
	}
}
