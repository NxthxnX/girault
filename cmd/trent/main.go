// Трент — доверенный центр протокола Жиро (консольное приложение).
//
//	trent init  [--config data/trent/config.json] [--force]  — сгенерировать n, e, d, g
//	trent serve [--config data/trent/config.json]            — обслуживать участников
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/NxthxnX/girault/internal/journal"
	"github.com/NxthxnX/girault/internal/storage"
	"github.com/NxthxnX/girault/internal/trent"
)

func usage() {
	fmt.Fprintf(os.Stderr, `Трент — доверенный центр протокола Жиро

Использование:
  trent init  [--config путь] [--force]   сгенерировать параметры n, e, d, g
  trent serve [--config путь]             принимать запросы участников
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	configPath := fs.String("config", filepath.Join("data", "trent", "config.json"), "файл конфигурации Трента")
	force := fs.Bool("force", false, "перезаписать существующие параметры (init)")
	fs.Parse(os.Args[2:])

	if err := run(cmd, *configPath, *force); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func run(cmd, configPath string, force bool) error {
	path, err := storage.ResolveConfig(configPath)
	if err != nil {
		return err
	}
	var cfg storage.TrentConfig
	if err := storage.ReadJSON(path, &cfg); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	store := storage.TrentStore{Dir: dir}
	log, err := journal.Open(cfg.Name, filepath.Join(dir, cfg.Name+".log"))
	if err != nil {
		return err
	}
	defer log.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	switch cmd {
	case "init":
		if store.HasParams() && !force {
			return fmt.Errorf("параметры уже существуют в %s (используйте --force для перегенерации)", dir)
		}
		_, err := trent.Initialize(ctx, cfg, store, log)
		return err
	case "serve":
		srv, err := trent.NewServer(cfg, store, log)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		log.Infof("для остановки нажмите Ctrl+C")
		err = srv.Serve(ctx, ln)
		log.Infof("Трент остановлен")
		return err
	default:
		usage()
		return fmt.Errorf("неизвестная команда %q", cmd)
	}
}
