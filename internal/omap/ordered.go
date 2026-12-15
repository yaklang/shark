// Package omap provides insertion ordered capture callback snapshots.
package omap

import (
	"slices"
	"sync"
)

type OrderedMap[K comparable, V any] struct {
	mu     sync.RWMutex
	keys   []K
	values map[K]V
}

func NewEmptyOrderedMap[K comparable, V any]() *OrderedMap[K, V] { return NewOrderedMap(make(map[K]V)) }
func NewOrderedMap[K comparable, V any](m map[K]V) *OrderedMap[K, V] {
	o := &OrderedMap[K, V]{values: m}
	for k := range m {
		o.keys = append(o.keys, k)
	}
	return o
}
func (o *OrderedMap[K, V]) Set(k K, v V) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.values[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.values[k] = v
}
func (o *OrderedMap[K, V]) Get(k K) (V, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	v, ok := o.values[k]
	return v, ok
}
func (o *OrderedMap[K, V]) Delete(k K) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if i := slices.Index(o.keys, k); i >= 0 {
		o.keys = slices.Delete(o.keys, i, i+1)
		delete(o.values, k)
	}
}
func (o *OrderedMap[K, V]) Keys() []K {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return slices.Clone(o.keys)
}
func (o *OrderedMap[K, V]) Values() []V { _, vs := o.snapshot(); return vs }
func (o *OrderedMap[K, V]) snapshot() ([]K, []V) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	vs := make([]V, len(o.keys))
	for i, k := range o.keys {
		vs[i] = o.values[k]
	}
	return slices.Clone(o.keys), vs
}
func (o *OrderedMap[K, V]) ForEach(f func(K, V) bool) {
	ks, vs := o.snapshot()
	for i, k := range ks {
		if !f(k, vs[i]) {
			break
		}
	}
}
