// peercli — консольный участник протокола Жиро (Алиса или Боб).
//
//	peercli --config data/alice/config.json [команда ...]
//
// Команды выполняются по порядку; без команд запускается интерактивный режим.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/NxthxnX/girault/internal/peer"
)

const help = `Команды:
  params              получить n, e, g у Трента
  register            зарегистрироваться у Трента (s, v = g^-s, ZKP, P)
  exchange            начать выработку общего ключа с собеседником
  key                 показать общий ключ (hex)
  status              показать состояние
  wait                ждать входящих соединений до Ctrl+C
  help, quit`

func main() {
	configPath := flag.String("config", "", "файл конфигурации участника (например data/alice/config.json)")
	flag.Parse()
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "укажите --config")
		os.Exit(2)
	}
	p, err := peer.Open(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
	defer p.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := p.Listen(ctx); err != nil {
		os.Exit(1)
	}

	if args := flag.Args(); len(args) > 0 {
		for _, a := range args {
			if a == "wait" {
				fmt.Println("ожидание входящих соединений, Ctrl+C для выхода")
				<-ctx.Done()
				return
			}
			if err := exec(p, a); err != nil {
				os.Exit(1)
			}
		}
		return
	}

	fmt.Println(help)
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		if err := sc.Err(); err != nil {
			os.Exit(1)
		}
		close(lines)
	}()
	for {
		fmt.Printf("%s> ", p.Config().Name)
		select {
		case <-ctx.Done():
			return
		case line, ok := <-lines:
			if !ok {
				return
			}
			line = strings.TrimSpace(line)
			if line == "quit" || line == "exit" {
				return
			}
			if line != "" {
				exec(p, line)
			}
		}
	}
}

func exec(p *peer.Participant, line string) error {
	cmd, rest, _ := strings.Cut(line, " ")
	rest = strings.TrimSpace(rest)
	var err error
	switch cmd {
	case "params":
		err = p.FetchParams()
	case "register":
		err = p.Register()
	case "exchange":
		err = p.StartKeyExchange()
	case "status":
		st := p.Status()
		fmt.Printf("имя=%s слушаю=%s собеседник=%s (%s) Трент=%s\nпараметры=%v (%d бит) зарегистрирован=%v ключ=%v\n",
			st.Name, st.Listen, st.PeerName, st.PeerAddr, st.TrentAddr, st.ParamsLoaded, st.ModulusBits, st.Registered, st.KeyEstablished)
	case "key":
		var k string
		if k, err = p.SessionKeyHex(); err == nil {
			fmt.Println("KEY=" + k)
		}
	case "help":
		fmt.Println(help)
	default:
		err = fmt.Errorf("неизвестная команда %q (help — список команд)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
	}
	return err
}
