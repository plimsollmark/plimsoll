package sandbox

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/plimsollmark/plimsoll/sandbox/internal/sessionkit"
)

var ErrInvalidRequest = errors.New("invalid sandbox request")

const (
	MaxCodeBytes        = 256 << 10
	MaxProjectBytes     = 4 << 20
	MaxProjectFiles     = 200
	MaxProjectSteps     = 20
	MaxProjectArtifacts = 100
	MaxProjectPathBytes = 1024
	MaxProjectStepBytes = 16 << 10
	// MaxFileJoinPieces is the most pieces one file join takes: the native helper's own bound
	// (sessionkit.MaxFileJoin), stated here for internal/wiretables, which writes it into every client.
	MaxFileJoinPieces = sessionkit.MaxFileJoin
	// MaxFileListBudget is the most bytes a list call's Budget may name; a read_many's may name 8 MiB.
	MaxFileListBudget = sessionkit.MaxFileListBudget
)

// ValidateRequest refuses a snippet request that must not run. Its error is marked
// NotDispatched: validation runs before any code.
func ValidateRequest(req Request) error { return refused(validateRequest(req)) }

func validateRequest(req Request) error {
	if err := validateMinimumIsolation(req.MinimumIsolation); err != nil {
		return err
	}
	if req.Code == "" {
		return fmt.Errorf("%w: code is required", ErrInvalidRequest)
	}
	if !utf8.ValidString(req.Code) || strings.ContainsRune(req.Code, '\x00') {
		return fmt.Errorf("%w: code must be valid UTF-8 without NUL bytes", ErrInvalidRequest)
	}
	if len(req.Code) > MaxCodeBytes {
		return fmt.Errorf("%w: code exceeds %d bytes", ErrInvalidRequest, MaxCodeBytes)
	}
	return nil
}

// validateFiles is the rule for files a request writes into the work directory, a
// project's or a cell's.
func validateFiles(files []File) error {
	if len(files) > MaxProjectFiles {
		return fmt.Errorf("%w: too many files (max %d)", ErrInvalidRequest, MaxProjectFiles)
	}
	total := 0
	seenFiles := make(map[string]struct{}, len(files))
	for _, file := range files {
		if err := validateProjectPath("file", file.Path); err != nil {
			return err
		}
		if !utf8.ValidString(file.Content) {
			return fmt.Errorf("%w: file %q content must be valid UTF-8", ErrInvalidRequest, file.Path)
		}
		if _, duplicate := seenFiles[file.Path]; duplicate {
			return fmt.Errorf("%w: duplicate file path %q", ErrInvalidRequest, file.Path)
		}
		seenFiles[file.Path] = struct{}{}
		if len(file.Content) > MaxProjectBytes-total {
			return fmt.Errorf("%w: files exceed %d bytes", ErrInvalidRequest, MaxProjectBytes)
		}
		total += len(file.Content)
	}
	return nil
}

// ValidateCellRequest refuses a cell that must not run. Its error is marked
// NotDispatched: validation runs before any code.
func ValidateCellRequest(req CellRequest) error { return refused(validateCellRequest(req)) }

func validateCellRequest(req CellRequest) error {
	if err := validateMinimumIsolation(req.MinimumIsolation); err != nil {
		return err
	}
	if !req.Language.Known() {
		return fmt.Errorf("%w: unknown cell language %q (want javascript or python)", ErrInvalidRequest, req.Language)
	}
	if req.Code == "" {
		return fmt.Errorf("%w: code is required", ErrInvalidRequest)
	}
	if !utf8.ValidString(req.Code) || strings.ContainsRune(req.Code, '\x00') {
		return fmt.Errorf("%w: code must be valid UTF-8 without NUL bytes", ErrInvalidRequest)
	}
	if len(req.Code) > MaxCodeBytes {
		return fmt.Errorf("%w: code exceeds %d bytes", ErrInvalidRequest, MaxCodeBytes)
	}
	return validateFiles(req.Files)
}

// ValidateProjectRequest refuses a project request that must not run. Its error is
// marked NotDispatched: validation runs before any code.
func ValidateProjectRequest(req ProjectRequest) error {
	return refused(validateProjectRequest(req))
}

func validateProjectRequest(req ProjectRequest) error {
	if err := validateMinimumIsolation(req.MinimumIsolation); err != nil {
		return err
	}
	if len(req.Steps) == 0 {
		return fmt.Errorf("%w: at least one step is required", ErrInvalidRequest)
	}
	if len(req.Steps) > MaxProjectSteps {
		return fmt.Errorf("%w: too many steps (max %d)", ErrInvalidRequest, MaxProjectSteps)
	}
	for i, step := range req.Steps {
		if !utf8.ValidString(step) || strings.ContainsRune(step, '\x00') {
			return fmt.Errorf("%w: step %d must be valid UTF-8 without NUL bytes", ErrInvalidRequest, i)
		}
		if len(step) > MaxProjectStepBytes {
			return fmt.Errorf("%w: step %d exceeds %d bytes", ErrInvalidRequest, i, MaxProjectStepBytes)
		}
	}
	if err := validateFiles(req.Files); err != nil {
		return err
	}
	if len(req.Artifacts) > MaxProjectArtifacts {
		return fmt.Errorf("%w: too many artifacts (max %d)", ErrInvalidRequest, MaxProjectArtifacts)
	}
	seenArtifacts := make(map[string]struct{}, len(req.Artifacts))
	for _, artifact := range req.Artifacts {
		if err := validateProjectPath("artifact", artifact); err != nil {
			return err
		}
		if _, duplicate := seenArtifacts[artifact]; duplicate {
			return fmt.Errorf("%w: duplicate artifact path %q", ErrInvalidRequest, artifact)
		}
		seenArtifacts[artifact] = struct{}{}
	}
	return nil
}

func validateMinimumIsolation(minimum IsolationClass) error {
	if minimum == IsolationUnknown {
		return nil
	}
	if minimum < IsolationProcess || minimum > IsolationVM {
		return fmt.Errorf("%w: minimum isolation must be process, container, kernel, or vm", ErrInvalidRequest)
	}
	return nil
}

// CheckMinimumIsolation verifies a validated request-specific isolation floor
// against the provider's current evidence. Call it immediately before admission
// and dispatch so a stale discovery/readiness result can never authorize a run.
// Its error is marked NotDispatched.
func CheckMinimumIsolation(actual, minimum IsolationClass) error {
	if err := validateMinimumIsolation(minimum); err != nil {
		return refused(err)
	}
	if minimum == IsolationUnknown {
		return nil
	}
	if actual == IsolationUnknown {
		// Not a weak boundary but a missing answer: the provider's last check found none, so
		// nothing is known to be too weak.
		return refused(fmt.Errorf("%w: the provider's isolation is not known right now: its last check got no answer or did not pass, so the requested minimum %s cannot be confirmed", ErrInsufficientIsolation, minimum))
	}
	if !actual.Meets(minimum) {
		return refused(fmt.Errorf("%w: provider isolation %s is below requested minimum %s", ErrInsufficientIsolation, actual, minimum))
	}
	return nil
}

// CheckResultIsolation verifies evidence attached to a completed remote result.
// A failure is deliberately distinct from CheckMinimumIsolation: the backend may
// already have executed code before returning false/weak evidence.
func CheckResultIsolation(actual, minimum IsolationClass) error {
	if err := validateMinimumIsolation(minimum); err != nil {
		return err
	}
	if minimum == IsolationUnknown {
		return nil
	}
	if !actual.Meets(minimum) {
		return fmt.Errorf("%w: result isolation %s is below requested minimum %s; execution may have occurred", ErrIsolationEvidenceMismatch, actual, minimum)
	}
	return nil
}

func validateProjectPath(kind, name string) error {
	if len(name) > MaxProjectPathBytes {
		return fmt.Errorf("%w: %s path exceeds %d bytes", ErrInvalidRequest, kind, MaxProjectPathBytes)
	}
	clean := path.Clean(name)
	if !utf8.ValidString(name) || name == "" || clean != name || clean == "." || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.IndexFunc(name, unicode.IsControl) >= 0 || strings.Contains(name, "\\") {
		return fmt.Errorf("%w: unsafe %s path %q", ErrInvalidRequest, kind, name)
	}
	return nil
}
