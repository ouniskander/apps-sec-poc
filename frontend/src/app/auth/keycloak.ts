import Keycloak from 'keycloak-js';

export const keycloak = new Keycloak({
  url: 'http://localhost:8080',
  realm: 'bank',
  clientId: 'bank-frontend',
});

/** Starts the OIDC login flow and resolves once a token is held. */
export function initKeycloak(): Promise<boolean> {
  return keycloak.init({
    onLoad: 'login-required',
    pkceMethod: 'S256',
    checkLoginIframe: false,
  });
}

export function currentUsername(): string {
  return (keycloak.tokenParsed as { preferred_username?: string })?.preferred_username ?? '';
}
