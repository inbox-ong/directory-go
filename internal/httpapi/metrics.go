package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	httpRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "directory_http_requests_total",
		Help: "Total de requests HTTP, por método/rota/status.",
	}, []string{"method", "route", "status"})

	httpRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "directory_http_request_duration_seconds",
		Help:    "Duração das requests HTTP, por método/rota.",
		Buckets: prometheus.DefBuckets,
	}, []string{"method", "route"})

	// ActivationChecksTotal é incrementado por activate.go a cada
	// checagem de validação funcional (DCR/JWKS) — resultado pass/fail.
	activationChecksTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "directory_activation_checks_total",
		Help: "Checagens de validação funcional (POST .../activate), por tipo e resultado.",
	}, []string{"check", "result"})

	registrationsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "directory_registrations_total",
		Help: "Total de auto-cadastros (POST /register) bem-sucedidos.",
	})

	certificatesIssuedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "directory_certificates_issued_total",
		Help: "Total de certificados emitidos (POST .../certificates).",
	})
)

// metricsMiddleware instrumenta toda request com contador+histograma —
// route vem do padrão chi (ex. "/admin/institutions/{institutionID}"),
// nunca o path cru, pra não estourar cardinalidade com UUIDs.
func metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

		next.ServeHTTP(rec, r)

		route := chi.RouteContext(r.Context()).RoutePattern()
		if route == "" {
			route = "unmatched"
		}
		httpRequestsTotal.WithLabelValues(r.Method, route, strconv.Itoa(rec.status)).Inc()
		httpRequestDuration.WithLabelValues(r.Method, route).Observe(time.Since(start).Seconds())
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func handleMetrics() http.Handler {
	return promhttp.Handler()
}
