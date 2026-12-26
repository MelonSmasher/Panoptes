import type { HitFacts } from "../data/types";

/** What passes requests on, by the server's key for it. The server has them in internal/classify/proxies. */
export const proxies: Record<string, string> = {
  caddy: "Caddy", haproxy: "HAProxy", "ingress-nginx": "Ingress NGINX", kong: "Kong", "nginx-proxy-manager": "Nginx Proxy Manager", traefik: "Traefik", varnish: "Varnish",
};

/** The keys of what it is, if it's known. There can be several, and then the server only gives their names. */
export const keysOf = ({ key, several }: NonNullable<HitFacts["reverseProxy"]>): string[] => (key ? [key] : Object.keys(proxies).filter((k) => several.includes(proxies[k]!))).filter((k) => Object.hasOwn(proxies, k));
