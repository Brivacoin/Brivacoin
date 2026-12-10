package chainnet

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestJSONShapeBoundsBeforeTypedAllocation(t *testing.T) {
	for _, input := range [][]byte{
		[]byte(`{"method":"blocks","method":"submit"}`),
		append(append(bytes.Repeat([]byte("["), 26), []byte("0")...), bytes.Repeat([]byte("]"), 26)...),
		append(append([]byte("["), bytes.Repeat([]byte("{},"), 16384)...), []byte("{}]")...),
		append(append([]byte(`{"method":"`), bytes.Repeat([]byte("x"), 4097)...), []byte(`"}`)...),
	} {
		if err := boundedJSON(input); err == nil {
			t.Fatal("accepted malicious JSON shape")
		}
	}
	if err := boundedJSON([]byte(`{"method":"blocks","height":0}`)); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteErrorsDoNotExposeLocalPaths(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("save: %w", &os.PathError{Op: "open", Path: "private-node-directory/wallet.enc", Err: os.ErrPermission}),
		&os.LinkError{Op: "rename", Old: "private-node-directory/temp", New: "private-node-directory/state", Err: os.ErrPermission},
	} {
		message := remoteError(err)
		if strings.Contains(message, "private-node-directory") || !strings.Contains(message, "node_storage_failure") {
			t.Fatal("local path leaked to a network peer")
		}
	}
}
