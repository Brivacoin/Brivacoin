package storage

import (
	"golang.org/x/sys/windows"
	"os"
)

func allocatedFile(f *os.File, n int64) bool {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) != nil {
		return false
	}
	return info.FileAttributes&(windows.FILE_ATTRIBUTE_SPARSE_FILE|windows.FILE_ATTRIBUTE_COMPRESSED) == 0 && info.NumberOfLinks > 0 && (uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)) == uint64(n)
}
