package httpapi

import (
	"context"
)

// loadAuthorisationServerDTOs monta a hierarquia inteira (AS -> ApiResource
// -> ApiDiscoveryEndpoint) de uma institution — usado tanto por
// /participants quanto por /organisations/{id}/authorisationservers.
func (s *Server) loadAuthorisationServerDTOs(ctx context.Context, institutionID int64, organisationID string) ([]AuthorisationServerDTO, error) {
	servers, err := s.store.ListAuthorisationServersByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}

	out := make([]AuthorisationServerDTO, 0, len(servers))
	for _, as := range servers {
		resourceDTOs, err := s.loadApiResourceDTOs(ctx, as.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, toAuthorisationServerDTO(as, organisationID, resourceDTOs))
	}
	return out, nil
}

func (s *Server) loadApiResourceDTOs(ctx context.Context, authServerID int64) ([]ApiResourceDTO, error) {
	resources, err := s.store.ListApiResourcesByAuthorisationServer(ctx, authServerID)
	if err != nil {
		return nil, err
	}

	out := make([]ApiResourceDTO, 0, len(resources))
	for _, r := range resources {
		endpoints, err := s.store.ListApiDiscoveryEndpointsByApiResource(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, toApiResourceDTO(r, endpoints))
	}
	return out, nil
}
