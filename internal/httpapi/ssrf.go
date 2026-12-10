package httpapi

import (
	"context"
	"fmt"
	"net"
)

// guardedDialContext devolve um DialContext que resolve o host antes de
// conectar e recusa endereços privados/loopback/link-local, a menos que
// allowPrivate esteja ligado. Sem isso, a validação funcional do
// auto-cadastro (POST .../activate) seria um SSRF de livro: qualquer um
// que se auto-cadastrasse poderia apontar redirectUris/jwksUri/DCR pra
// qualquer endereço, e o Diretório faria a requisição de saída por ele —
// inclusive contra a própria rede interna de quem hospeda o serviço.
//
// allowPrivate precisa ficar ligado quando o ecossistema
// simulado (participantes de teste) roda em endereços privados/host.docker.internal
// — ver DIRECTORY_ALLOW_PRIVATE_VALIDATION_TARGETS.
func guardedDialContext(base dialContextFunc, allowPrivate bool) dialContextFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !allowPrivate {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}

			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolvendo destino: %w", err)
			}
			for _, ip := range ips {
				if isPrivateOrLoopback(ip) {
					return nil, fmt.Errorf("destino não permitido (endereço privado/loopback): %s", ip)
				}
			}
		}

		return base(ctx, network, addr)
	}
}

type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func isPrivateOrLoopback(ip net.IP) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified()
}
