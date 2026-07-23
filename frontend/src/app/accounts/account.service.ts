import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

export interface Account {
  id: number;
  iban: string;
  balance: number;
}

export interface TransferRequest {
  fromAccountId: number;
  toAccountId: number;
  amount: number;
  description: string;
}

export interface Transaction {
  description: string;
  amount: number;
  direction: string;
}

export interface AccountDetail {
  id: number;
  iban: string;
  balance: number;
  ownerUsername: string;
  transactions: Transaction[];
}

const API = 'http://localhost:8081/api';

@Injectable({ providedIn: 'root' })
export class AccountService {
  private http = inject(HttpClient);

  list(): Observable<Account[]> {
    return this.http.get<Account[]>(`${API}/accounts`);
  }

  transfer(request: TransferRequest): Observable<void> {
    return this.http.post<void>(`${API}/transfers`, request);
  }

  accountDetail(id: number): Observable<AccountDetail> {
    return this.http.get<AccountDetail>(`${API}/accounts/${id}`);
  }
}
