import { Component } from '@angular/core';
import { AccountsComponent } from './accounts/accounts.component';
import { currentUsername, keycloak } from './auth/keycloak';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [AccountsComponent],
  template: `
    <header style="display:flex;justify-content:space-between;align-items:center">
      <h1>Demo Bank <small style="color:crimson">(intentionally insecure)</small></h1>
      <div>
        Signed in as <strong>{{ username }}</strong>
        <button (click)="logout()">Log out</button>
      </div>
    </header>
    <app-accounts />
  `,
})
export class AppComponent {
  username = currentUsername();

  logout(): void {
    keycloak.logout({ redirectUri: 'http://localhost:4200' });
  }
}
