import { bootstrapApplication } from '@angular/platform-browser';
import { appConfig } from './app/app.config';
import { AppComponent } from './app/app.component';
import { initKeycloak } from './app/auth/keycloak';

initKeycloak()
  .then((authenticated) => {
    if (!authenticated) {
      console.error('Keycloak did not authenticate the user');
      return;
    }
    return bootstrapApplication(AppComponent, appConfig);
  })
  .catch((err) => console.error('Keycloak init failed', err));
