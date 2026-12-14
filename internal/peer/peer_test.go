package peer

import (
	"bytes"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/NxthxnX/girault/internal/journal"
	"github.com/NxthxnX/girault/internal/storage"
	"github.com/NxthxnX/girault/internal/trent"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestEndToEnd(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()

	// Трент.
	tcfg := storage.TrentConfig{Name: "trent", Listen: "127.0.0.1:0", ModulusBits: 512, PublicExponent: 65537}
	tstore := storage.TrentStore{Dir: filepath.Join(root, "trent")}
	tlog, err := journal.Open("trent", filepath.Join(tstore.Dir, "trent.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer tlog.Close()
	if _, err := trent.Initialize(ctx, tcfg, tstore, tlog); err != nil {
		t.Fatal(err)
	}
	srv, err := trent.NewServer(tcfg, tstore, tlog)
	if err != nil {
		t.Fatal(err)
	}
	tln, err := net.Listen("tcp", tcfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx, tln)

	// Алиса и Боб.
	aliceAddr, bobAddr := freeAddr(t), freeAddr(t)
	mk := func(name, listen, peerName, peerAddr string) *Participant {
		dir := filepath.Join(root, name)
		cfg := storage.PeerConfig{Name: name, Listen: listen, PeerName: peerName, PeerAddr: peerAddr, TrentAddr: tln.Addr().String()}
		if err := storage.WriteJSON(filepath.Join(dir, "config.json"), cfg, false); err != nil {
			t.Fatal(err)
		}
		p, err := Open(filepath.Join(dir, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		if err := p.Listen(ctx); err != nil {
			t.Fatal(err)
		}
		return p
	}
	alice := mk("alice", aliceAddr, "bob", bobAddr)
	bob := mk("bob", bobAddr, "alice", aliceAddr)

	// Выработка ключа до регистрации должна завершаться ошибкой.
	if err := alice.StartKeyExchange(); err == nil {
		t.Fatal("выработка ключа без регистрации должна завершаться ошибкой")
	}
	for _, p := range []*Participant{alice, bob} {
		if err := p.FetchParams(); err != nil {
			t.Fatal(err)
		}
		if err := p.Register(); err != nil {
			t.Fatal(err)
		}
	}

	keys := func() ([]byte, []byte) {
		ka, err := alice.sessionKey()
		if err != nil {
			t.Fatal(err)
		}
		kb, err := bob.sessionKey()
		if err != nil {
			t.Fatal(err)
		}
		return ka, kb
	}
	waitKey := func(p *Participant) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if p.Status().KeyEstablished {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: ключ не выработан", p.cfg.Name)
	}

	// Первым начинает Боб.
	if err := bob.StartKeyExchange(); err != nil {
		t.Fatal(err)
	}
	waitKey(alice)
	ka, kb := keys()
	if !bytes.Equal(ka, kb) || len(ka)*8 != 256 {
		t.Fatalf("ключи после инициации Бобом не совпадают")
	}

	// Затем начинает Алиса: ключ Жиро статический, поэтому он тот же.
	if err := alice.StartKeyExchange(); err != nil {
		t.Fatal(err)
	}
	ka2, kb2 := keys()
	if !bytes.Equal(ka2, kb2) || !bytes.Equal(ka2, ka) {
		t.Fatalf("ключи после инициации Алисой отличаются")
	}

	// Одновременный старт с двух сторон.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, p := range []*Participant{alice, bob} {
		wg.Go(func() { ; errs[i] = p.StartKeyExchange() })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("одновременный старт: %v / %v", errs[0], errs[1])
	}

	// Ключ в файле совпадает с ключом в памяти.
	fileKey, err := bob.store.LoadSessionKey()
	if err != nil || !bytes.Equal(fileKey, ka) {
		t.Fatalf("session_key.hex не совпадает с выработанным ключом")
	}

	// Повторная регистрация того же имени с другим ключом отвергается Трентом.
	alice.mu.Lock()
	alice.creds = nil
	alice.mu.Unlock()
	if err := alice.Register(); err == nil {
		t.Fatal("Трент должен отвергать повторную регистрацию с другим ключом")
	}

	// Перезапуск: всё загружается из файлов.
	re, err := Open(filepath.Join(root, "bob", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if st := re.Status(); !st.ParamsLoaded || !st.Registered || !st.KeyEstablished {
		t.Fatalf("после перезапуска состояние не восстановлено: %+v", st)
	}
}
