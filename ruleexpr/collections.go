package ruleexpr

import "reflect"

func offset(i, n int) int {
	if i < 0 {
		return i + n
	}
	return i
}

func index(obj, key any) any {
	switch v := obj.(type) {
	case []byte:
		return v[offset(number(key), len(v))]
	case string:
		return v[offset(number(key), len(v))]
	case []any:
		return v[offset(number(key), len(v))]
	case map[string]any:
		return v[key.(string)]
	}
	v := reflect.ValueOf(obj)
	if v.Kind() == reflect.Map {
		x := v.MapIndex(convert(key, v.Type().Key()))
		if x.IsValid() {
			return x.Interface()
		}
		return reflect.Zero(v.Type().Elem()).Interface()
	}
	return v.Index(offset(number(key), v.Len())).Interface()
}

func setIndex(obj, key, val any) {
	if data, ok := obj.([]byte); ok {
		data[offset(number(key), len(data))] = byte(number(val))
		return
	}
	v := reflect.ValueOf(obj)
	if v.Kind() == reflect.Map {
		v.SetMapIndex(convert(key, v.Type().Key()), convert(val, v.Type().Elem()))
		return
	}
	v.Index(offset(number(key), v.Len())).Set(convert(val, v.Type().Elem()))
}

func slice(obj, low, high any) any {
	v := reflect.ValueOf(obj)
	n := v.Len()
	lo, hi := 0, n
	if low != nil {
		lo = offset(number(low), n)
	}
	if high != nil {
		hi = offset(number(high), n)
	}
	if lo < 0 || hi > n || lo > hi {
		panic("slice exceeds input")
	}
	return v.Slice(lo, hi).Interface()
}

func literal(t reflect.Type, items []any) any {
	if t.Kind() == reflect.Map {
		m := reflect.MakeMapWithSize(t, len(items)/2)
		for i := 0; i < len(items); i += 2 {
			m.SetMapIndex(convert(items[i], t.Key()), convert(items[i+1], t.Elem()))
		}
		return m.Interface()
	}
	v := reflect.MakeSlice(t, len(items), len(items))
	for i, item := range items {
		v.Index(i).Set(convert(item, t.Elem()))
	}
	return v.Interface()
}

// Each loop owns one cursor, reused when an enclosing loop starts it again.
type iterator struct {
	data       []byte
	other      reflect.Value
	entries    *reflect.MapIter
	pos, limit int
}

func (it *iterator) reset(src any) {
	*it = iterator{}
	if b, ok := src.([]byte); ok {
		it.data = b
		it.limit = len(b)
		return
	}
	v := reflect.ValueOf(src)
	switch v.Kind() {
	case reflect.Map:
		it.entries = v.MapRange()
	case reflect.Slice, reflect.Array, reflect.String:
		it.other = v
		it.limit = v.Len()
	default:
		it.limit = number(src)
	}
}

func (it *iterator) next(binding iteration, slots []any) bool {
	k, v := binding.key, binding.value
	if it.entries != nil {
		if !it.entries.Next() {
			return false
		}
		if k >= 0 {
			slots[k] = it.entries.Key().Interface()
		}
		if v >= 0 {
			slots[v] = it.entries.Value().Interface()
		}
		return true
	}
	i := it.pos
	if i >= it.limit {
		return false
	}
	it.pos++
	if k >= 0 {
		slots[k] = boxed(i)
	}
	if v >= 0 {
		switch {
		case it.data != nil:
			slots[v] = it.data[i]
		case it.other.IsValid():
			slots[v] = it.other.Index(i).Interface()
		default:
			slots[v] = boxed(i)
		}
	}
	return true
}
