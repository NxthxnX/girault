// peercli — консольный участник протокола Жиро (Алиса или Боб).
//
//	peercli --config data/alice/config.json [команда ...]
//
// Команды выполняются по порядку; без команд запускается интерактивный режим.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/NxthxnX/girault/internal/peer"
)

const help = `Команды:
  params              получить n, e, g у Трента
  register            зарегистрироваться у Трента (s, v = g^-s, ZKP, P)
  status              показать состояние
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

	if args := flag.Args(); len(args) > 0 {
		for _, a := range args {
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
		line, ok := <-lines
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

func exec(p *peer.Participant, line string) error {
	cmd, rest, _ := strings.Cut(line, " ")
	rest = strings.TrimSpace(rest)
	var err error
	switch cmd {
	case "params":
		err = p.FetchParams()
	case "register":
		err = p.Register()
	case "status":
		st := p.Status()
		fmt.Printf("имя=%s слушаю=%s собеседник=%s (%s) Трент=%s\nпараметры=%v (%d бит) зарегистрирован=%v ключ=%v\n",
			st.Name, st.Listen, st.PeerName, st.PeerAddr, st.TrentAddr, st.ParamsLoaded, st.ModulusBits, st.Registered, st.KeyEstablished)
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
