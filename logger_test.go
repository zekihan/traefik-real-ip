package traefik_real_ip

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
)

func captureStartupLogs(t *testing.T, start func()) string {
	t.Helper()

	logFile, err := os.CreateTemp(t.TempDir(), "startup.log")
	if err != nil {
		t.Fatal(err)
	}

	stdout := os.Stdout
	os.Stdout = logFile

	defer func() {
		os.Stdout = stdout

		closeErr := logFile.Close()
		if closeErr != nil {
			t.Error(closeErr)
		}
	}()

	start()

	logs, err := os.ReadFile(logFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	return string(logs)
}

func TestNewPluginLogger(t *testing.T) {
	logger := NewPluginLogger(t.Context(), "test-plugin", LogLevelDebug)
	if logger.pluginName != "test-plugin" {
		t.Errorf("Expected pluginName to be 'test-plugin', got '%s'", logger.pluginName)
	}
}

func TestNewPluginLogger_InvalidLevelWarning(t *testing.T) {
	logs := captureStartupLogs(t, func() {
		NewPluginLogger(t.Context(), "test", "invalid-level")
	})

	if strings.Count(logs, "level=") != 1 || !strings.Contains(logs, "level=WARN") ||
		!strings.Contains(logs, "configuredLevel=invalid-level") {
		t.Errorf("expected one warning level and a separate configured level, got %s", logs)
	}
}

func TestPluginLogger_PreservesSharedArguments(t *testing.T) {
	logger := NewPluginLogger(t.Context(), "test", LogLevelInfo)
	args := []any{slog.String("source", "fixture"), "reserved"}

	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {
			logger.Info("Loading", args[:1]...)
		})
	}

	group.Wait()

	if args[1] != "reserved" {
		t.Errorf("logging overwrote the next caller argument with %v", args[1])
	}
}

func TestNewPluginLogger_PreservesDefault(t *testing.T) {
	hostLogger := slog.Default()

	t.Cleanup(func() {
		if slog.Default() != hostLogger {
			slog.SetDefault(hostLogger)
		}
	})

	NewPluginLogger(t.Context(), "test-plugin", LogLevelError)

	if slog.Default() != hostLogger {
		t.Fatal("creating a plugin logger replaced the host's default logger")
	}
}

func TestNewPluginLogger_LogLevels(t *testing.T) {
	levels := []string{
		LogLevelDebug,
		LogLevelInfo,
		LogLevelWarn,
		LogLevelError,
		"",
		"invalid-level",
	}
	for _, level := range levels {
		t.Run(level, func(t *testing.T) {
			logger := NewPluginLogger(t.Context(), "test", level)
			if logger == nil {
				t.Errorf("expected non-nil logger for level %q", level)
			}
		})
	}
}

func TestPluginLogger_LogMethods(t *testing.T) {
	level := &slog.LevelVar{}
	level.Set(slog.LevelDebug)

	var buf bytes.Buffer

	handler := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: level, AddSource:

	// Create PluginLogger with custom logger writing to buf
	false, ReplaceAttr: nil})

	logger := &PluginLogger{
		logger:     slog.New(handler),
		pluginName: "unit-test",
	}

	logger.Debug("debug message", slog.String("key", "value"))
	logger.Info("info message", slog.Int("num", 42))
	logger.Warn("warn message")
	logger.Error("error message", errTest)

	logs := buf.String()
	if !strings.Contains(logs, "debug message") ||
		!strings.Contains(logs, "info message") ||
		!strings.Contains(logs, "warn message") ||
		!strings.Contains(logs, "error message") {
		t.Errorf("Log output missing expected messages: %s", logs)
	}

	if !strings.Contains(logs, "plugin=unit-test") {
		t.Errorf("Log output missing plugin name: %s", logs)
	}
}

var errTest = errors.New("test error")

func TestErrorAttr(t *testing.T) {
	attr := ErrorAttr(errTest)
	if attr.Key != "error" {
		t.Errorf("Expected key 'error', got '%s'", attr.Key)
	}

	group := attr.Value.Group()
	foundMsg := false
	foundStack := false

	for _, a := range group {
		if a.Key == "exceptionMessage" && a.Value.String() == "test error" {
			foundMsg = true
		}

		if a.Key == "exceptionStacktrace" && a.Value.String() != "" {
			foundStack = true
		}
	}

	if !foundMsg || !foundStack {
		t.Errorf("ErrorAttr missing expected fields: %+v", group)
	}
}

func TestErrorAttrWithoutStack(t *testing.T) {
	attr := ErrorAttrWithoutStack(errTest)
	if attr.Key != "error" {
		t.Errorf("Expected key 'error', got '%s'", attr.Key)
	}

	group := attr.Value.Group()
	foundMsg := false

	for _, a := range group {
		if a.Key == "exceptionMessage" && a.Value.String() == "test error" {
			foundMsg = true
		}
	}

	if !foundMsg {
		t.Errorf("ErrorAttrWithoutStack missing exceptionMessage: %+v", group)
	}
}

var errReplace = errors.New("replace error")

func TestReplaceAttr(t *testing.T) {
	attr := slog.Any("err", errReplace)

	replaced := replaceAttr([]string{}, attr)
	if replaced.Key != "err" && replaced.Key != "error" {
		t.Errorf("replaceAttr did not replace error attr as expected: %+v", replaced)
	}
}

func TestReplaceAttr_NonErrorAny(t *testing.T) {
	// KindAny value that is not an error should be returned unchanged.
	attr := slog.Any("key", struct{ Name string }{"value"})

	replaced := replaceAttr([]string{}, attr)
	if replaced.Key != "key" {
		t.Errorf("expected key %q, got %q", "key", replaced.Key)
	}
}
