//go:build windows

package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceTransitionTimeout = 60 * time.Second

type windowsSCMServiceController struct {
	manager *mgr.Mgr
	service *mgr.Service
}

func openWindowsUpdateService(serviceName string) (*windowsSCMServiceController, *windows.SID, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, nil, fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	service, err := manager.OpenService(serviceName)
	if err != nil {
		_ = manager.Disconnect()
		return nil, nil, fmt.Errorf("open Windows service %q: %w", serviceName, err)
	}
	configuration, err := service.Config()
	if err != nil {
		_ = service.Close()
		_ = manager.Disconnect()
		return nil, nil, fmt.Errorf("read Windows service account: %w", err)
	}
	expectedAccount := `NT SERVICE\` + serviceName
	if !strings.EqualFold(configuration.ServiceStartName, expectedAccount) {
		_ = service.Close()
		_ = manager.Disconnect()
		return nil, nil, fmt.Errorf("Windows service %q does not run as its expected virtual service account", serviceName)
	}
	serviceSID, _, _, err := windows.LookupSID("", configuration.ServiceStartName)
	if err != nil {
		_ = service.Close()
		_ = manager.Disconnect()
		return nil, nil, fmt.Errorf("resolve Windows service account SID: %w", err)
	}
	return &windowsSCMServiceController{manager: manager, service: service}, serviceSID, nil
}

func (controller *windowsSCMServiceController) Close() error {
	var resultErr error
	if controller.service != nil {
		resultErr = errors.Join(resultErr, controller.service.Close())
	}
	if controller.manager != nil {
		resultErr = errors.Join(resultErr, controller.manager.Disconnect())
	}
	return resultErr
}

func (controller *windowsSCMServiceController) Stop(ctx context.Context) error {
	status, err := controller.service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service before stop: %w", err)
	}
	if status.State != svc.Stopped && status.State != svc.StopPending {
		if _, err := controller.service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("request Windows service stop: %w", err)
		}
	}
	if err := controller.waitForState(ctx, svc.Stopped); err != nil {
		return fmt.Errorf("wait for Windows service to stop: %w", err)
	}
	return nil
}

func (controller *windowsSCMServiceController) Start(ctx context.Context) error {
	status, err := controller.service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service before start: %w", err)
	}
	if status.State != svc.Running && status.State != svc.StartPending {
		if err := controller.service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("request Windows service start: %w", err)
		}
	}
	if err := controller.waitForState(ctx, svc.Running); err != nil {
		return fmt.Errorf("wait for Windows service to start: %w", err)
	}
	return nil
}

func (controller *windowsSCMServiceController) waitForState(ctx context.Context, expected svc.State) error {
	waitContext, cancel := context.WithTimeout(ctx, windowsServiceTransitionTimeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := controller.service.Query()
		if err != nil {
			return fmt.Errorf("query Windows service state: %w", err)
		}
		if status.State == expected {
			return nil
		}
		select {
		case <-waitContext.Done():
			return waitContext.Err()
		case <-ticker.C:
		}
	}
}

func writeWindowsServiceMarker(dataDir, version, suffix string, owner *windows.SID) (resultErr error) {
	if !updateAttemptVersion.MatchString(version) || owner == nil {
		return errors.New("service marker version and owner are required")
	}
	if suffix != ".attempt" && suffix != ".rolled_back" {
		return errors.New("service marker type is invalid")
	}
	if err := validateReadyPath(dataDir); err != nil {
		return fmt.Errorf("validate Windows service marker directory: %w", err)
	}
	markerPath := filepath.Join(dataDir, "update", version+suffix)
	if _, err := os.Lstat(markerPath); err == nil {
		return verifyWindowsServiceMarker(markerPath, version, owner)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect Windows service marker: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(markerPath), ".service-marker-*.tmp")
	if err != nil {
		return fmt.Errorf("create Windows service marker: %w", err)
	}
	temporaryPath := file.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary Windows service marker: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect Windows service marker: %w", err)
	}
	if _, err := file.WriteString(version + "\n"); err != nil {
		_ = file.Close()
		return fmt.Errorf("write Windows service marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync Windows service marker: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close Windows service marker: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(temporaryPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		return fmt.Errorf("set Windows service marker owner: %w", err)
	}
	from, err := windows.UTF16PtrFromString(temporaryPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(markerPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFile(from, to); err != nil {
		if os.IsExist(err) {
			return os.ErrExist
		}
		return fmt.Errorf("install Windows service marker: %w", err)
	}
	return nil
}

func verifyWindowsServiceMarker(path, version string, owner *windows.SID) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 130 {
		return errors.New("existing Windows service marker is not a bounded regular file")
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect existing Windows service marker owner: %w", err)
	}
	markerOwner, _, err := descriptor.Owner()
	if err != nil || markerOwner == nil || !markerOwner.Equals(owner) {
		return errors.New("existing Windows service marker has an unexpected owner")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read existing Windows service marker: %w", err)
	}
	if string(content) != version+"\n" {
		return errors.New("existing Windows service marker does not match the update version")
	}
	return nil
}

func restoreWindowsPreviousBinary(currentPath, previousPath string) error {
	failedPath := currentPath + ".update-failed"
	_, failedErr := os.Lstat(failedPath)
	if failedErr == nil {
		_, currentErr := os.Lstat(currentPath)
		_, previousErr := os.Lstat(previousPath)
		if errors.Is(currentErr, os.ErrNotExist) && previousErr == nil {
			if err := validateWindowsOwnedFile(previousPath); err != nil {
				return fmt.Errorf("validate previous update binary during rollback recovery: %w", err)
			}
			previousName, nameErr := windows.UTF16PtrFromString(previousPath)
			if nameErr != nil {
				return nameErr
			}
			currentName, nameErr := windows.UTF16PtrFromString(currentPath)
			if nameErr != nil {
				return nameErr
			}
			if err := windows.MoveFile(previousName, currentName); err != nil {
				return fmt.Errorf("resume installation of previous update binary: %w", err)
			}
			return nil
		}
		if currentErr == nil && errors.Is(previousErr, os.ErrNotExist) {
			if err := validateWindowsOwnedFile(currentPath); err != nil {
				return fmt.Errorf("validate restored update binary: %w", err)
			}
			return nil
		}
		return errors.New("retained failed update binary does not match an interrupted rollback state")
	} else if !errors.Is(failedErr, os.ErrNotExist) {
		return fmt.Errorf("inspect failed update binary path: %w", failedErr)
	}
	if err := validateWindowsOwnedFile(currentPath); err != nil {
		return fmt.Errorf("validate failed update binary: %w", err)
	}
	if err := validateWindowsOwnedFile(previousPath); err != nil {
		return fmt.Errorf("validate previous update binary: %w", err)
	}
	currentName, err := windows.UTF16PtrFromString(currentPath)
	if err != nil {
		return err
	}
	failedName, err := windows.UTF16PtrFromString(failedPath)
	if err != nil {
		return err
	}
	previousName, err := windows.UTF16PtrFromString(previousPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFile(currentName, failedName); err != nil {
		return fmt.Errorf("retain failed update binary before rollback: %w", err)
	}
	if err := windows.MoveFile(previousName, currentName); err != nil {
		if restoreErr := windows.MoveFile(failedName, currentName); restoreErr != nil {
			return fmt.Errorf("restore previous update binary failed: %v; restore candidate binary failed: %w", err, restoreErr)
		}
		return fmt.Errorf("install previous update binary: %w", err)
	}
	return nil
}
