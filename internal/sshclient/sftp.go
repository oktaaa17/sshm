package sshclient

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

// UploadFile copies a local file to a remote path over SFTP.
func UploadFile(client *ssh.Client, localPath, remotePath string) (int64, error) {
	return UploadFileContext(context.Background(), client, localPath, remotePath)
}

// UploadFileContext copies a local file to a remote path over SFTP with context cancellation,
// explicit MkdirAll error handling, POSIX mode/mtime preservation, and partial-file cleanup (P-06).
func UploadFileContext(ctx context.Context, client *ssh.Client, localPath, remotePath string) (int64, error) {
	sc, err := sftp.NewClient(client)
	if err != nil {
		return 0, fmt.Errorf("failed to start SFTP subsystem: %w", err)
	}
	defer sc.Close()

	cleanLocal := filepath.Clean(localPath)
	src, err := os.Open(cleanLocal) // #nosec G304 -- local source path provided explicitly by CLI user
	if err != nil {
		return 0, err
	}
	defer src.Close()

	srcInfo, err := src.Stat()
	if err != nil {
		return 0, err
	}

	// If remotePath ends with / or is an existing remote directory, append local basename.
	if strings.HasSuffix(remotePath, "/") {
		remotePath = path.Join(remotePath, filepath.Base(cleanLocal))
	} else if info, err := sc.Stat(remotePath); err == nil && info.IsDir() {
		remotePath = path.Join(remotePath, filepath.Base(cleanLocal))
	}

	if dir := path.Dir(remotePath); dir != "" && dir != "." {
		if err := sc.MkdirAll(dir); err != nil {
			return 0, fmt.Errorf("failed to create remote directory %s: %w", dir, err)
		}
	}

	dst, err := sc.Create(remotePath)
	if err != nil {
		return 0, fmt.Errorf("failed to create remote file %s: %w", remotePath, err)
	}

	n, copyErr := io.Copy(dst, ctxReader{ctx: ctx, r: src})
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		_ = sc.Remove(remotePath)
		if copyErr != nil {
			return n, copyErr
		}
		return n, closeErr
	}

	// Best-effort preserve file mode and modification time.
	_ = sc.Chmod(remotePath, srcInfo.Mode().Perm())
	_ = sc.Chtimes(remotePath, srcInfo.ModTime(), srcInfo.ModTime())
	return n, nil
}

// DownloadFile copies a remote file to a local path over SFTP.
func DownloadFile(client *ssh.Client, remotePath, localPath string) (int64, error) {
	return DownloadFileContext(context.Background(), client, remotePath, localPath)
}

// DownloadFileContext copies a remote file to a local path over SFTP with context cancellation,
// mtime preservation, and partial-file cleanup on failure (P-06).
func DownloadFileContext(ctx context.Context, client *ssh.Client, remotePath, localPath string) (int64, error) {
	sc, err := sftp.NewClient(client)
	if err != nil {
		return 0, fmt.Errorf("failed to start SFTP subsystem: %w", err)
	}
	defer sc.Close()

	src, err := sc.Open(remotePath)
	if err != nil {
		return 0, fmt.Errorf("failed to open remote file %s: %w", remotePath, err)
	}
	defer src.Close()

	srcInfo, _ := src.Stat()

	if info, err := os.Stat(localPath); err == nil && info.IsDir() {
		localPath = filepath.Join(localPath, path.Base(remotePath))
	} else if strings.HasSuffix(localPath, "/") || strings.HasSuffix(localPath, `\`) {
		if err := os.MkdirAll(localPath, 0o750); err != nil {
			return 0, err
		}
		localPath = filepath.Join(localPath, path.Base(remotePath))
	}

	cleanLocal := filepath.Clean(localPath)
	dst, err := os.Create(cleanLocal) // #nosec G304 -- local destination path provided explicitly by CLI user
	if err != nil {
		return 0, err
	}

	n, copyErr := io.Copy(dst, ctxReader{ctx: ctx, r: src})
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(cleanLocal)
		if copyErr != nil {
			return n, copyErr
		}
		return n, closeErr
	}

	if srcInfo != nil {
		_ = os.Chtimes(cleanLocal, srcInfo.ModTime(), srcInfo.ModTime())
	}
	return n, nil
}
