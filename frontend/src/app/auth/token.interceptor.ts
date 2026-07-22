import { HttpInterceptorFn } from '@angular/common/http';
import { from, switchMap } from 'rxjs';
import { keycloak } from './keycloak';

/**
 * Attaches the bearer token to every /api call, refreshing it first if it expires
 * within 30 seconds.
 */
export const tokenInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.includes('/api/')) {
    return next(req);
  }

  return from(keycloak.updateToken(30).catch(() => false)).pipe(
    switchMap(() =>
      next(
        req.clone({
          setHeaders: { Authorization: `Bearer ${keycloak.token}` },
        }),
      ),
    ),
  );
};
