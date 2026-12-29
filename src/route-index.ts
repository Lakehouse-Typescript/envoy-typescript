import type { HttpRoute } from './config.js';

interface RouteIndex {
  byPath: Map<string, number[]>;
  prefixLengths: Set<number>;
  general: number[];
}

// A route configuration update supplies a new array. Keep only positions here,
// since a filter can change the request path, headers or metadata between lookups.
const indexes = new WeakMap<readonly HttpRoute[], RouteIndex | null>();

function indexRoutes(routes: readonly HttpRoute[]): RouteIndex | null {
  const byPath = new Map<string, number[]>();
  const prefixLengths = new Set<number>();
  const general: number[] = [];
  for (let i = 0; i < routes.length; i++) {
    const { kind, value, caseSensitive } = routes[i].match;
    if (!caseSensitive || (kind !== 'path' && kind !== 'prefix' && kind !== 'path_separated_prefix')) {
      general.push(i);
      continue;
    }
    if (kind !== 'path') prefixLengths.add(value.length);
    const positions = byPath.get(value);
    if (positions) positions.push(i);
    else byPath.set(value, [i]);
  }
  // Keep a linear search for tables mostly made of general matchers.
  if (general.length + prefixLengths.size >= routes.length / 2) return null;
  return { byPath, prefixLengths, general };
}

export function findRoute(
  routes: readonly HttpRoute[],
  path: string,
  matches: (route: HttpRoute) => boolean,
): HttpRoute | undefined {
  if (routes.length < 64) return routes.find(matches);
  let index = indexes.get(routes);
  if (index === undefined) {
    index = indexRoutes(routes);
    indexes.set(routes, index);
  }
  if (!index) return routes.find(matches);

  // A shorter prefix can precede an exact path. Preserve configuration order,
  // including the order of runtime sampling and all non-path predicates.
  const positions = index.general.slice();
  const exact = index.byPath.get(path);
  if (exact) {
    if (positions.length + exact.length >= routes.length / 2) return routes.find(matches);
    for (const i of exact) positions.push(i);
  }
  for (const length of index.prefixLengths) {
    if (length >= path.length) continue;
    const bucket = index.byPath.get(path.slice(0, length));
    if (!bucket) continue;
    if (positions.length + bucket.length >= routes.length / 2) return routes.find(matches);
    for (const i of bucket) positions.push(i);
  }
  positions.sort((a, b) => a - b);
  for (const i of positions) {
    const route = routes[i];
    if (matches(route)) return route;
  }
  return undefined;
}
