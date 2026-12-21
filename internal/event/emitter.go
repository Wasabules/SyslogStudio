// Package event is how the receiver says what happens — messages, statistics,
// alerts — without knowing who listens.
package event

// EventEmitter is whoever listens: the window, the service's connections, or
// a test. Nothing here knows a window toolkit, because the service and the
// headless mode link this package and have no window.
type EventEmitter interface {
	Emit(eventName string, data ...interface{})
}
