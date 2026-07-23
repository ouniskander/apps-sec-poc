import { Component, ViewChild } from '@angular/core';
import { AccountsComponent } from './accounts/accounts.component';
import { TransferComponent } from './transfer/transfer.component';
import { TransactionsComponent } from './transactions/transactions.component';
import { currentUsername, keycloak } from './auth/keycloak';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [AccountsComponent, TransferComponent, TransactionsComponent],
  template: `
    <header style="display:flex;justify-content:space-between;align-items:center">
      <h1>Demo Bank <small style="color:crimson">(intentionally insecure)</small></h1>
      <div>
        Signed in as <strong>{{ username }}</strong>
        <button (click)="logout()">Log out</button>
      </div>
    </header>
    <app-accounts #accountList />
    <app-transfer (completed)="accountList.reload(); txns.ngOnChanges()" />
    <app-transactions #txns [accountId]="1001" />
  `,
})
export class AppComponent {
  @ViewChild('accountList') accountList!: AccountsComponent;

  username = currentUsername();

  logout(): void {
    keycloak.logout({ redirectUri: 'http://localhost:4200' });
  }
}
