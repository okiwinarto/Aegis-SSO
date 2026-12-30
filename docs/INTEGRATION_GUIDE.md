# Panduan Integrasi Aplikasi ke Aegis SSO

Panduan teknis langkah demi langkah bagi tim pengembang untuk menghubungkan aplikasi yang sudah berjalan (maupun aplikasi baru) ke **Aegis** (*Identity Provider OIDC / OAuth 2.1 & Portal Aplikasi*).

> **Prinsip utama:** Kamu **tidak perlu membangun ulang aplikasi lama**. Database bisnis, tabel utama, middleware otorisasi, dan antarmuka aplikasi tetap utuh. Yang ditambahkan hanyalah jembatan (*bridge*) login OIDC tipis + penautan kolom `sso_sub` pada tabel `users` lokal.

---

## Daftar Isi

1. [Gambaran Arsitektur & Alur Login](#1-gambaran-arsitektur--alur-login)
2. [Endpoint Resmi Aegis & Kontrak Klaim](#2-endpoint-resmi-aegis--kontrak-klaim)
3. [Langkah 1 — Daftarkan Aplikasi di Panel Admin Aegis](#3-langkah-1--daftarkan-aplikasi-di-panel-admin-aegis)
4. [Langkah 2 — Siapkan Database & Account Linking Akun Lama](#4-langkah-2--siapkan-database--account-linking-akun-lama)
5. [Langkah 3 — Implementasi Integrasi (AI Kit & Per Tech Stack)](#5-langkah-3--implementasi-integrasi-ai-kit--per-tech-stack)
   - [A. Jalur Tercepat via AI Integration Kit](#a-jalur-tercepat-via-ai-integration-kit-510-menit)
   - [B. Laravel (PHP 8.2+)](#b-laravel-php-82)
   - [C. Node.js / Next.js (App Router + TypeScript)](#c-nodejs--nextjs-app-router--typescript)
   - [D. Golang (1.22+)](#d-golang-122)
   - [E. Tech Stack Lain (Python, Ruby, .NET, dll.)](#e-tech-stack-lain-python-ruby-net-dll)
6. [Langkah 4 — Logout Terpusat, Back-Channel Logout & Introspection](#6-langkah-4--logout-terpusat-back-channel-logout--introspection)
7. [Langkah 5 — Strategi Migrasi Bertahap Tanpa Ganggu User](#7-langkah-5--strategi-migrasi-bertahap-tanpa-ganggu-user)
8. [Langkah 6 — Uji Coba Lokal & Checklist QA Pra-Produksi](#8-langkah-6--uji-coba-lokal--checklist-qa-pra-produksi)
9. [Troubleshooting Cepat](#9-troubleshooting-cepat)

---

## 1. Gambaran Arsitektur & Alur Login

Aegis bertindak sebagai **OpenID Connect (OIDC) / OAuth 2.1 Authorization Server** khusus untuk **Confidential Server-Side Client** (pertukaran token wajib dilakukan dari backend menggunakan `client_id` + `client_secret` + **PKCE `S256`**).

### Dua Mode Aplikasi di Portal Aegis

| Mode | Fungsi | Kapan Dipakai |
| --- | --- | --- |
| **Bookmark (Login Manual)** | Menampilkan kartu aplikasi di `/portal` sebagai tautan langsung tanpa SSO. | Hari ke-1 untuk aplikasi lama yang belum sempat diubah kodenya. |
| **OIDC SSO** | Login terpusat penuh (1 identitas, 2FA wajib, peran independen per aplikasi, pencabutan akses terpusat). | Target utama semua aplikasi yang sudah dipasangi jembatan OIDC. |

### Alur Login Lengkap (Authorization Code + PKCE `S256`)

```mermaid
sequenceDiagram
    actor User as Pengguna (Browser)
    participant Portal as Aegis Portal (/portal)
    participant App as Aplikasi Klien (Backend)
    participant Aegis as Aegis OIDC Server

    User->>Portal: 1. Klik kartu aplikasi (/launch/[slug])
    Portal->>App: 2. Redirect ke Launch URL (mis. /auth/sso/login)
    App->>App: 3. Buat state, nonce, PKCE verifier & challenge (S256)<br/>Simpan di session/cookie HttpOnly singkat
    App->>Aegis: 4. Redirect ke /api/auth/oauth2/authorize
    Aegis->>Aegis: 5. Cek sesi aktif + wajib 2FA + izin & role user di app ini
    alt Belum login / belum 2FA
        Aegis->>User: Tampilkan /login -> /login/verify-2fa (atau /setup-mfa)
        User->>Aegis: Selesaikan login & 2FA
    end
    Aegis->>App: 6. Redirect ke Redirect URI (?code=...&state=...)
    App->>App: 7. Verifikasi state cocok (anti-CSRF)
    App->>Aegis: 8. POST /api/auth/oauth2/token (Basic Auth + code + code_verifier)
    Aegis-->>App: 9. Balas id_token (JWT EdDSA) + access_token
    App->>Aegis: 10. Ambil public key dari /api/auth/jwks (di-cache)
    App->>App: 11. Verifikasi signature JWT, iss, aud, exp, nonce<br/>Tautkan user via sso_sub / email_verified<br/>Regenerasi sesi lokal + simpan app_role & groups
    App->>User: 12. Masuk ke /dashboard aplikasi
```

> **Catatan alur langsung (SP-Initiated):** Pengguna juga bisa langsung membuka URL aplikasi (tanpa lewat `/portal`), lalu klik tombol **"Masuk dengan Aegis"**. Aegis otomatis mempertahankan alur OIDC dan mengembalikan pengguna ke aplikasi setelah selesai login + 2FA.

---

## 2. Endpoint Resmi Aegis & Kontrak Klaim

Ganti `<AEGIS_URL>` dengan domain produksi Aegis (mis. `https://aegis.domainanda.com`) atau `http://localhost:3000` saat uji coba lokal.

### Daftar Endpoint OIDC

| Endpoint | URL |
| --- | --- |
| **OIDC Discovery** | `<AEGIS_URL>/.well-known/openid-configuration` |
| **Authorization** | `<AEGIS_URL>/api/auth/oauth2/authorize` |
| **Token Exchange** | `<AEGIS_URL>/api/auth/oauth2/token` |
| **JWKS (Public Keys)** | `<AEGIS_URL>/api/auth/jwks` |
| **UserInfo** | `<AEGIS_URL>/api/auth/oauth2/userinfo` |
| **Token Introspection (RFC 7662)** | `<AEGIS_URL>/api/auth/oauth2/introspect` |
| **End-Session (Logout)** | `<AEGIS_URL>/api/auth/oauth2/end-session` |

### Kontrak Klaim `id_token` & `userinfo`

Semua aplikasi akan menerima struktur klaim standar yang sama persis:

| Klaim | Tipe | Wajib Diverifikasi? | Penjelasan |
| --- | --- | --- | --- |
| `iss` | `string` | **Ya** | Harus sama persis dengan `SSO_ISSUER_URL` (`<AEGIS_URL>`). |
| `aud` | `string` | **Ya** | Harus sama persis dengan `SSO_CLIENT_ID` aplikasi ini. |
| `exp` | `number` | **Ya** | Waktu kedaluwarsa token (diverifikasi otomatis oleh library JWT). |
| `nonce` | `string` | **Ya** | Harus sama persis dengan `nonce` yang disimpan saat mulai login (anti-replay). |
| `sub` | `string` | **Ya** | **ID permanen unik user di Aegis.** Simpan di kolom `sso_sub` tabel `users` lokal. |
| `email` | `string` | Ya (saat linking) | Alamat email huruf kecil milik user (tersedia jika scope mencakup `email`). |
| `email_verified` | `boolean` | **Ya (saat linking)** | Wajib `true` sebelum menautkan akun lama berdasarkan email. |
| `name` | `string` | Opsional | Nama tampilan lengkap user (tersedia jika scope mencakup `profile`). |
| `sso_user_type` | `"internal" \| "external"` | Opsional | Tipe akun. Pada aplikasi `internal_only`, Aegis hanya menerbitkan token untuk `"internal"`. |
| `app_role` | `string` | **Ya (allowlist)** | Peran efektif user khusus di aplikasi ini (mis. `"admin"`, `"editor"`, `"member"`). Satu akun bisa jadi `"admin"` di App A, `"member"` di App B, dan ditolak di App C. |
| `groups` | `string[]` | Opsional | Daftar `slug` grup milik user yang sudah di-scope aman untuk aplikasi ini (bebas bocor antar klien eksternal). |
| `sid` | `string` | Opsional | ID sesi Aegis. Simpan di sesi lokal bila kamu menerapkan Back-Channel Logout. |

### Aturan Scopes & Refresh Token
- Scope standar: `openid profile email`
- `offline_access` (refresh token) **dinonaktifkan secara default** di Aegis. Jangan meminta scope `offline_access` kecuali Super Admin secara eksplisit menyalakan opsi tersebut untuk aplikasimu.
- Masa berlaku `access_token` & `id_token` mengikuti konfigurasi server Aegis (default `900` detik / 15 menit). Aplikasi web server-side cukup menggunakan sesi lokalnya sendiri setelah `id_token` terverifikasi saat login.

---

## 3. Langkah 1 — Daftarkan Aplikasi di Panel Admin Aegis

Langkah ini dilakukan oleh **Super Admin Aegis** di `<AEGIS_URL>/admin/apps`:

1. Buka **Panel Admin → Aplikasi** (`/admin/apps`) lalu klik **Tambah Aplikasi**.
2. Isi informasi aplikasi:
   - **Nama & Slug:** mis. `Keuangan Internal` (`keuangan`).
   - **Mode:** pilih **OIDC SSO**.
   - **Launch URL:** URL tujuan saat user mengklik kartu aplikasi dari `/portal` — arahkan langsung ke route mulai login SSO aplikasimu (mis. `https://keuangan.domainanda.com/auth/sso/login`).
   - **Audience:**
     - `internal_only` — khusus staf internal; akun eksternal diblokir keras oleh server Aegis.
     - `external_allowed` — boleh diakses staf internal dan mitra eksternal yang ditugaskan.
   - **Available Roles & Default Role:** daftarkan semua nilai role yang dikenali aplikasimu (urut dari hak tertinggi ke terendah, mis. `admin, finance, viewer`, default `viewer`).
   - **Redirect URIs:** URL callback persis aplikasimu (mis. `https://keuangan.domainanda.com/auth/sso/callback`). Di produksi wajib `https://` tanpa wildcard.
   - **Post-Logout Redirect URIs:** URL tujuan setelah user keluar dari Aegis (mis. `https://keuangan.domainanda.com/login`).
   - **Back-Channel Logout URI (opsional, direkomendasikan untuk app sensitif):** mis. `https://keuangan.domainanda.com/oidc/backchannel-logout`.
3. Setelah disimpan, **salin `Client ID` dan `Client Secret`** dari modal konfirmasi:
   - **`Client Secret` hanya ditampilkan satu kali.** Simpan langsung ke `.env` server aplikasi atau password manager tim.
   - Jika hilang, Super Admin dapat menekan **Putar Client Secret** pada halaman detail aplikasi, lalu segera perbarui `.env` aplikasi terkait.
4. **Tugaskan akses pengguna uji coba** di tab **Akses & Peran** (`/admin/apps/[id]/access`):
   - **Penting:** Role `super_admin` di Aegis **tidak otomatis** memberi izin masuk ke aplikasi klien. Kamu tetap wajib menugaskan user atau grup ke aplikasi tersebut dan memilih `app_role`-nya.
5. Buka tab **Integration Kit** (`/admin/apps/[id]/integration`) untuk menyalin template `.env`, potongan kode, dan **Prompt AI** yang sudah terisi otomatis dengan konfigurasi aplikasi tersebut.

---

## 4. Langkah 2 — Siapkan Database & Account Linking Akun Lama

Agar akun & data historis user di aplikasi lama **tidak hilang** dan **tidak duplikat**, tambahkan minimal kolom `sso_sub` pada tabel `users` lokal:

```sql
ALTER TABLE users
  ADD COLUMN sso_sub VARCHAR(191) NULL UNIQUE,
  ADD COLUMN sso_role VARCHAR(64) NULL;
```

*(Opsional: jika menerapkan Back-Channel Logout, simpan juga `sso_sid` pada tabel sesi lokal atau indeks `user_id` di tabel `sessions` agar sesi user bisa dicabut seketika.)*

### Urutan Pencocokan Akun Wajib (Anti Account Takeover)

Terapkan urutan persis berikut pada route callback setelah `id_token` lolos verifikasi kriptografi JWKS:

1. **Cari berdasarkan `sso_sub` (prioritas utama):**
   - Query `WHERE sso_sub = claims.sub`.
   - Jika ketemu → langsung gunakan user tersebut (sinkronkan `name`, `email`, dan `sso_role` jika berubah).
2. **Penautan akun lama satu kali (jika `sso_sub` belum ketemu):**
   - **Syarat wajib:** periksa `claims.email_verified === true`. Jika bukan `true`, **tolak login** (jangan pernah menautkan akun dari email yang belum terverifikasi).
   - Query `WHERE LOWER(email) = LOWER(claims.email) AND sso_sub IS NULL`.
   - Jika ketemu → simpan `sso_sub = claims.sub` ke baris user lama tersebut. Login berikutnya akan selalu cocok di langkah 1 meski user suatu saat mengganti alamat email.
   - Jika ada baris dengan email sama tetapi `sso_sub` sudah terisi nilai *berbeda* → **tolak login** (`403`) karena konflik identitas.
3. **Pengguna baru (belum ada di tabel `users` lokal):**
   - Karena Aegis sudah memastikan hanya user yang ditugaskan yang bisa mendapat token untuk aplikasi ini, sebagian besar aplikasi aman melakukan **Just-In-Time (JIT) Provisioning** (otomatis membuat baris `users` baru dengan `sso_sub`, `email`, `name`, `role = appRole`, dan password random/null).
   - Jika aplikasi memang mensyaratkan pembuatan profil manual terlebih dulu, tampilkan halaman error yang jelas (`403`).
4. **Validasi Role (Allowlist):**
   - Selalu cek `claims.app_role` terhadap daftar role yang diizinkan oleh aplikasimu. Jangan pernah menerima role mentah dari query parameter atau body browser.
5. **Regenerasi Session ID:**
   - Wajib regenerasi session ID lokal setelah login sukses untuk mencegah *Session Fixation*.

---

## 5. Langkah 3 — Implementasi Integrasi (AI Kit & Per Tech Stack)

### A. Jalur Tercepat via AI Integration Kit (5–10 Menit)

Karena banyak aplikasi tim dibangun dengan bantuan AI coding assistant:

1. Buka Aegis → **Panel Admin → Aplikasi → pilih aplikasi → tab Integration Kit**.
2. Pilih stack aplikasimu (**Laravel**, **Next.js / Node.js**, atau **Golang**).
3. Salin template **`.env`** ke file `.env` proyek aplikasi (dan ganti `<PASTE_CLIENT_SECRET_HERE>` dengan secret asli; pastikan `.env` ada di `.gitignore`).
4. Klik **Salin Prompt AI** lalu tempel ke AI coding assistant di repo aplikasimu, tambahkan 1 kalimat konteks singkat, contoh:
   > *"Pasang integrasi Aegis SSO ini berdampingan dengan sistem login yang sudah ada. Map klaim `app_role` ke kolom `role` pada tabel `users`, dan jangan hapus fitur bisnis yang ada."*
5. Setelah AI selesai menulis kode, wajib verifikasi manual 5 poin keamanan berikut:
   - `SSO_CLIENT_SECRET` **tidak ada** di kode sumber, Git, atau prefix `NEXT_PUBLIC_*` / `VITE_*`.
   - `id_token` diverifikasi kriptografinya memakai JWKS (`iss`, `aud`, `exp`, `nonce`), bukan sekadar `base64_decode` / `jwt.decode`.
   - PKCE `S256` (`code_challenge` + `code_verifier`) dan `state` (anti-CSRF) aktif.
   - Penautan email lama mengecek `email_verified === true` dan `sso_sub IS NULL`.
   - Session ID lokal di-regenerate saat login.

---

### B. Laravel (PHP 8.2+)

#### 1. Install Package
```bash
composer require firebase/php-jwt
```

#### 2. Tambahkan `.env` & `config/services.php`

Di `.env` (jangan pernah commit ke Git):
```env
SSO_ISSUER_URL=https://aegis.domainanda.com
SSO_DISCOVERY_URL=https://aegis.domainanda.com/.well-known/openid-configuration
SSO_CLIENT_ID=<client_id_dari_aegis>
SSO_CLIENT_SECRET=<client_secret_dari_aegis>
SSO_REDIRECT_URI=https://app.domainanda.com/auth/sso/callback
SSO_POST_LOGOUT_REDIRECT_URI=https://app.domainanda.com/login
SSO_SCOPES="openid profile email"
```

Di `config/services.php`:
```php
'sso' => [
    'issuer_url' => rtrim((string) env('SSO_ISSUER_URL', ''), '/'),
    'discovery_url' => env('SSO_DISCOVERY_URL'),
    'client_id' => env('SSO_CLIENT_ID'),
    'client_secret' => env('SSO_CLIENT_SECRET'),
    'redirect_uri' => env('SSO_REDIRECT_URI'),
    'post_logout_redirect_uri' => env('SSO_POST_LOGOUT_REDIRECT_URI'),
    'scopes' => env('SSO_SCOPES', 'openid profile email'),
],
```

#### 3. Migration Tabel `users`
```php
// database/migrations/xxxx_add_sso_columns_to_users_table.php
Schema::table('users', function (Blueprint $table) {
    $table->string('sso_sub', 191)->nullable()->unique()->after('id');
    $table->string('sso_role', 64)->nullable()->after('email');
});
```
Pastikan `'sso_sub'` dan `'sso_role'` masuk ke `$fillable` pada `App\Models\User`.

#### 4. Controller (`app/Http/Controllers/SsoController.php`)
```php
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;

class SsoController extends Controller
{
    private const ALLOWED_ROLES = ['admin', 'member'];
    private const DEFAULT_ROLE = 'member';

    private function discovery(): array
    {
        return Cache::remember('aegis.discovery', 3600, fn () =>
            Http::timeout(10)->get(config('services.sso.discovery_url'))->throw()->json()
        );
    }

    public function redirect(Request $request)
    {
        $discovery = $this->discovery();

        $state = Str::random(40);
        $nonce = Str::random(40);
        $verifier = Str::random(64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        $request->session()->put('sso_state', $state);
        $request->session()->put('sso_nonce', $nonce);
        $request->session()->put('sso_verifier', $verifier);

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => config('services.sso.client_id'),
            'redirect_uri' => config('services.sso.redirect_uri'),
            'scope' => config('services.sso.scopes', 'openid profile email'),
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ]);

        return redirect($discovery['authorization_endpoint'] . '?' . $query);
    }

    public function callback(Request $request)
    {
        if ($request->filled('error')) {
            return redirect('/login')->withErrors([
                'sso' => 'Autentikasi Aegis dibatalkan atau ditolak.',
            ]);
        }

        $expectedState = (string) $request->session()->pull('sso_state', '');
        $expectedNonce = (string) $request->session()->pull('sso_nonce', '');
        $codeVerifier = (string) $request->session()->pull('sso_verifier', '');

        abort_unless(
            $expectedState !== '' && hash_equals($expectedState, (string) $request->query('state')),
            403,
            'Invalid OIDC state'
        );

        $discovery = $this->discovery();
        $tokenRes = Http::timeout(10)
            ->asForm()
            ->withBasicAuth(config('services.sso.client_id'), config('services.sso.client_secret'))
            ->post($discovery['token_endpoint'], [
                'grant_type' => 'authorization_code',
                'code' => (string) $request->query('code'),
                'redirect_uri' => config('services.sso.redirect_uri'),
                'code_verifier' => $codeVerifier,
            ])
            ->throw()
            ->json();

        $jwks = Cache::remember('aegis.jwks', 300, fn () =>
            Http::timeout(10)->get($discovery['jwks_uri'])->throw()->json()
        );
        $claims = (array) JWT::decode($tokenRes['id_token'], JWK::parseKeySet($jwks));

        abort_unless(($claims['iss'] ?? null) === config('services.sso.issuer_url'), 403);
        abort_unless(($claims['aud'] ?? null) === config('services.sso.client_id'), 403);
        abort_unless(
            $expectedNonce !== '' && hash_equals($expectedNonce, (string) ($claims['nonce'] ?? '')),
            403
        );

        $sub = (string) ($claims['sub'] ?? '');
        $email = strtolower(trim((string) ($claims['email'] ?? '')));
        $emailVerified = ($claims['email_verified'] ?? false) === true;
        $name = (string) ($claims['name'] ?? $email);

        $rawRole = (string) ($claims['app_role'] ?? '');
        $appRole = in_array($rawRole, self::ALLOWED_ROLES, true)
            ? $rawRole
            : self::DEFAULT_ROLE;

        // 1. Cari berdasarkan sso_sub
        $user = User::where('sso_sub', $sub)->first();

        // 2. Jika belum ada, tautkan akun lama sekali saja bila email_verified === true & sso_sub NULL
        if (! $user && $emailVerified && $email !== '') {
            $user = User::whereRaw('LOWER(email) = ?', [$email])
                ->whereNull('sso_sub')
                ->first();
            if ($user) {
                $user->update(['sso_sub' => $sub, 'sso_role' => $appRole]);
            }
        }

        // 3. JIT Provisioning (hapus blok ini jika akun harus dibuat manual di app)
        if (! $user && $emailVerified && $email !== '') {
            $conflict = User::whereRaw('LOWER(email) = ?', [$email])->exists();
            abort_if($conflict, 403, 'Konflik identitas email pada akun lokal.');

            $user = User::create([
                'sso_sub' => $sub,
                'name' => $name,
                'email' => $email,
                'password' => bcrypt(Str::random(40)),
                'sso_role' => $appRole,
            ]);
        }

        abort_if(! $user, 403, 'Akun lokal tidak ditemukan atau belum terverifikasi.');

        if ($user->sso_role !== $appRole) {
            $user->update(['sso_role' => $appRole]);
        }

        Auth::login($user);
        $request->session()->regenerate();
        $request->session()->put('sso_role', $appRole);
        $request->session()->put('sso_groups', $claims['groups'] ?? []);
        $request->session()->put('sso_user_type', $claims['sso_user_type'] ?? 'internal');
        $request->session()->put('sso_sid', $claims['sid'] ?? null);

        return redirect()->intended('/dashboard');
    }

    public function logout(Request $request)
    {
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $discovery = $this->discovery();
        $endSession = $discovery['end_session_endpoint'] ?? null;

        if ($endSession && config('services.sso.post_logout_redirect_uri')) {
            $query = http_build_query([
                'client_id' => config('services.sso.client_id'),
                'post_logout_redirect_uri' => config('services.sso.post_logout_redirect_uri'),
            ]);
            return redirect($endSession . '?' . $query);
        }

        return redirect('/login');
    }
}
```

#### 5. Daftarkan Routes (`routes/web.php`)
```php
Route::get('/auth/sso/login', [SsoController::class, 'redirect'])->name('sso.login');
Route::get('/auth/sso/callback', [SsoController::class, 'callback'])->name('sso.callback');
Route::post('/auth/sso/logout', [SsoController::class, 'logout'])->middleware('auth')->name('sso.logout');

// Opsional: Back-Channel Logout (kecualikan dari CSRF di bootstrap/app.php!)
Route::post('/oidc/backchannel-logout', [SsoController::class, 'backchannelLogout']);
```

Di `bootstrap/app.php` (Laravel 11/12) jika memakai Back-Channel Logout:
```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->validateCsrfTokens(except: [
        'oidc/backchannel-logout',
    ]);
})
```

---

### C. Node.js / Next.js (App Router + TypeScript)

#### 1. Install Package
```bash
npm install jose
```

#### 2. Environment Variables (Server-Only — JANGAN pakai `NEXT_PUBLIC_*`)
```env
SSO_ISSUER_URL=https://aegis.domainanda.com
SSO_DISCOVERY_URL=https://aegis.domainanda.com/.well-known/openid-configuration
SSO_CLIENT_ID=<client_id_dari_aegis>
SSO_CLIENT_SECRET=<client_secret_dari_aegis>
SSO_REDIRECT_URI=https://app.domainanda.com/api/auth/sso/callback
SSO_POST_LOGOUT_REDIRECT_URI=https://app.domainanda.com/login
SSO_SCOPES="openid profile email"
```

#### 3. Route Mulai Login (`src/app/api/auth/sso/login/route.ts`)
```ts
import crypto from "node:crypto";
import { NextResponse } from "next/server";

export async function GET() {
  const issuer = process.env.SSO_ISSUER_URL!.replace(/\/+$/, "");
  const state = crypto.randomBytes(24).toString("base64url");
  const nonce = crypto.randomBytes(24).toString("base64url");
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const authorizeUrl = new URL(`${issuer}/api/auth/oauth2/authorize`);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", process.env.SSO_CLIENT_ID!);
  authorizeUrl.searchParams.set("redirect_uri", process.env.SSO_REDIRECT_URI!);
  authorizeUrl.searchParams.set(
    "scope",
    process.env.SSO_SCOPES ?? "openid profile email",
  );
  authorizeUrl.searchParams.set("state", state);
  authorizeUrl.searchParams.set("nonce", nonce);
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");

  const secure = process.env.NODE_ENV === "production";
  const cookieOpts = {
    httpOnly: true,
    sameSite: "lax" as const,
    secure,
    path: "/",
    maxAge: 600,
  };

  const res = NextResponse.redirect(authorizeUrl);
  res.cookies.set("sso_state", state, cookieOpts);
  res.cookies.set("sso_nonce", nonce, cookieOpts);
  res.cookies.set("sso_verifier", verifier, cookieOpts);
  return res;
}
```

#### 4. Route Callback (`src/app/api/auth/sso/callback/route.ts`)
```ts
import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { NextRequest, NextResponse } from "next/server";

const ALLOWED_ROLES = new Set(["admin", "member"]);
const DEFAULT_ROLE = "member";

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export async function GET(request: NextRequest) {
  const issuer = process.env.SSO_ISSUER_URL!.replace(/\/+$/, "");
  const code = request.nextUrl.searchParams.get("code") ?? "";
  const state = request.nextUrl.searchParams.get("state") ?? "";
  const expectedState = request.cookies.get("sso_state")?.value ?? "";
  const expectedNonce = request.cookies.get("sso_nonce")?.value ?? "";
  const codeVerifier = request.cookies.get("sso_verifier")?.value ?? "";

  if (!code || !state || !expectedState || !codeVerifier || !safeEqual(state, expectedState)) {
    return NextResponse.json({ error: "Invalid OIDC state" }, { status: 403 });
  }

  const basicAuth = Buffer.from(
    `${process.env.SSO_CLIENT_ID}:${process.env.SSO_CLIENT_SECRET}`,
  ).toString("base64");

  const tokenRes = await fetch(`${issuer}/api/auth/oauth2/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${basicAuth}`,
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: process.env.SSO_REDIRECT_URI!,
      code_verifier: codeVerifier,
    }),
  });

  if (!tokenRes.ok) {
    return NextResponse.json({ error: "Token exchange failed" }, { status: 401 });
  }

  const tokens = (await tokenRes.json()) as { id_token: string; access_token: string };
  const jwks = createRemoteJWKSet(new URL(`${issuer}/api/auth/jwks`));
  const { payload } = await jwtVerify(tokens.id_token, jwks, {
    issuer,
    audience: process.env.SSO_CLIENT_ID!,
  });

  const tokenNonce = typeof payload.nonce === "string" ? payload.nonce : "";
  if (!expectedNonce || !tokenNonce || !safeEqual(tokenNonce, expectedNonce)) {
    return NextResponse.json({ error: "Invalid nonce" }, { status: 403 });
  }

  const sub = String(payload.sub);
  const email = typeof payload.email === "string" ? payload.email.toLowerCase() : "";
  const emailVerified = payload.email_verified === true;
  const name = typeof payload.name === "string" ? payload.name : email;
  const rawRole = typeof payload.app_role === "string" ? payload.app_role : "";
  const appRole = ALLOWED_ROLES.has(rawRole) ? rawRole : DEFAULT_ROLE;
  const groups = Array.isArray(payload.groups) ? payload.groups.map(String) : [];
  const ssoUserType = payload.sso_user_type === "external" ? "external" : "internal";
  const sid = typeof payload.sid === "string" ? payload.sid : null;

  // TODO:
  // 1. Cari user lokal via sso_sub === sub
  // 2. Jika tidak ketemu & emailVerified === true, tautkan user lama (email sama & sso_sub IS NULL)
  // 3. Simpan sesi lokal HttpOnly baru berisi { userId, appRole, groups, ssoUserType, sid }
  void { sub, email, emailVerified, name, appRole, groups, ssoUserType, sid };

  const res = NextResponse.redirect(new URL("/dashboard", request.url));
  res.cookies.delete("sso_state");
  res.cookies.delete("sso_nonce");
  res.cookies.delete("sso_verifier");
  return res;
}
```

#### 5. Route Logout (`src/app/api/auth/sso/logout/route.ts`)
```ts
import { NextResponse } from "next/server";

export async function POST() {
  const issuer = process.env.SSO_ISSUER_URL!.replace(/\/+$/, "");
  const endSessionUrl = new URL(`${issuer}/api/auth/oauth2/end-session`);
  endSessionUrl.searchParams.set("client_id", process.env.SSO_CLIENT_ID!);
  if (process.env.SSO_POST_LOGOUT_REDIRECT_URI) {
    endSessionUrl.searchParams.set(
      "post_logout_redirect_uri",
      process.env.SSO_POST_LOGOUT_REDIRECT_URI,
    );
  }

  // TODO: Hapus sesi/cookie lokal aplikasi Anda di sini
  return NextResponse.json({ redirectTo: endSessionUrl.toString() });
}
```

---

### D. Golang (1.22+)

#### 1. Install Package
```bash
go get github.com/coreos/go-oidc/v3/oidc golang.org/x/oauth2
```

#### 2. Environment Variables
```env
SSO_ISSUER_URL=https://aegis.domainanda.com
SSO_CLIENT_ID=<client_id_dari_aegis>
SSO_CLIENT_SECRET=<client_secret_dari_aegis>
SSO_REDIRECT_URI=https://app.domainanda.com/auth/sso/callback
SSO_POST_LOGOUT_REDIRECT_URI=https://app.domainanda.com/login
SSO_SCOPES="openid profile email"
```

#### 3. Package `sso` (Login & Callback)
```go
package sso

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"os"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Claims struct {
	Sub           string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Name          string   `json:"name"`
	SsoUserType   string   `json:"sso_user_type"`
	AppRole       string   `json:"app_role"`
	Groups        []string `json:"groups"`
	Nonce         string   `json:"nonce"`
	Sid           string   `json:"sid"`
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func NewOAuthConfig(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	issuer := strings.TrimRight(os.Getenv("SSO_ISSUER_URL"), "/")
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, nil, err
	}
	scopes := strings.Fields(os.Getenv("SSO_SCOPES"))
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	cfg := &oauth2.Config{
		ClientID:     os.Getenv("SSO_CLIENT_ID"),
		ClientSecret: os.Getenv("SSO_CLIENT_SECRET"),
		RedirectURL:  os.Getenv("SSO_REDIRECT_URI"),
		Endpoint:     provider.Endpoint(),
		Scopes:       scopes,
	}
	return provider, cfg, nil
}

func HandleLogin(w http.ResponseWriter, r *http.Request, cfg *oauth2.Config, secureCookie bool) {
	state, _ := randomToken(24)
	nonce, _ := randomToken(24)
	verifier := oauth2.GenerateVerifier()

	for name, val := range map[string]string{
		"sso_state":    state,
		"sso_nonce":    nonce,
		"sso_verifier": verifier,
	} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    val,
			Path:     "/",
			MaxAge:   600,
			HttpOnly: true,
			Secure:   secureCookie,
			SameSite: http.SameSiteLaxMode,
		})
	}

	url := cfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, url, http.StatusFound)
}

func HandleCallback(w http.ResponseWriter, r *http.Request, provider *oidc.Provider, cfg *oauth2.Config) {
	stateCookie, err := r.Cookie("sso_state")
	nonceCookie, err2 := r.Cookie("sso_nonce")
	verifierCookie, err3 := r.Cookie("sso_verifier")
	if err != nil || err2 != nil || err3 != nil {
		http.Error(w, "missing oidc cookies", http.StatusForbidden)
		return
	}

	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(stateCookie.Value)) != 1 {
		http.Error(w, "invalid state", http.StatusForbidden)
		return
	}

	token, err := cfg.Exchange(
		r.Context(),
		r.URL.Query().Get("code"),
		oauth2.VerifierOption(verifierCookie.Value),
	)
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}

	idToken, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(r.Context(), rawIDToken)
	if err != nil {
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}

	var claims Claims
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "invalid claims", http.StatusForbidden)
		return
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonceCookie.Value)) != 1 {
		http.Error(w, "invalid nonce", http.StatusForbidden)
		return
	}

	// 1. Cari user lokal via sso_sub == claims.Sub
	// 2. Jika belum ada && claims.EmailVerified, tautkan akun lama berdasarkan strings.ToLower(claims.Email)
	// 3. Validasi claims.AppRole terhadap allowlist aplikasi, simpan sesi lokal baru (regenerasi session ID)
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}
```

---

### E. Tech Stack Lain (Python, Ruby, .NET, dll.)

Aegis mematuhi standar **OpenID Connect Core 1.0 + OAuth 2.1**, sehingga bisa dihubungkan dengan library OIDC standar bahasa apa pun (mis. `authlib` di Python/FastAPI/Django, `omniauth_openid_connect` di Ruby, `Microsoft.AspNetCore.Authentication.OpenIdConnect` di .NET):

1. Arahkan discovery ke `<AEGIS_URL>/.well-known/openid-configuration`.
2. Gunakan **Authorization Code Flow** dengan **PKCE `S256`** dan **Client Secret** (`client_secret_basic` atau `client_secret_post`) dari backend.
3. Minta scope `openid profile email`.
4. Validasi `state`, `nonce`, `iss`, `aud`, `exp`, dan signature JWKS (`EdDSA`).
5. Hubungkan identitas menggunakan `sub` → `sso_sub` (fallback sekali via `email` hanya jika `email_verified == true` dan `sso_sub IS NULL`).
6. Baca otorisasi dari `app_role` (allowlisted) dan `groups`.
7. Regenerasi sesi lokal saat login dan arahkan logout ke `end_session_endpoint`.

---

## 6. Langkah 4 — Logout Terpusat, Back-Channel Logout & Introspection

### Kapan Perlu Back-Channel Logout & Introspection?

- **Aplikasi standar:** cukup gunakan `end_session_endpoint` saat user klik Logout + masa sesi lokal yang wajar.
- **Aplikasi sensitif (keuangan, HR, panel operasional kritis):** sangat disarankan memasang **Back-Channel Logout** (dan opsional **RFC 7662 Token Introspection** pada aksi kritis) agar saat Admin menurunkan role, mengeluarkan user dari grup, atau me-suspend akun di Aegis, sesi di aplikasimu langsung mati saat itu juga.

### Spesifikasi Back-Channel Logout Aegis

Saat terjadi pencabutan akses/sesi, Aegis mengirim request `POST` (`application/x-www-form-urlencoded`, body `logout_token=<JWT>`) ke **Back-Channel Logout URI** aplikasimu dengan batas waktu **5 detik** dan **`redirect: "error"`** (endpoint **tidak boleh** merespons 301/302 redirect, dan di produksi wajib HTTPS publik yang bukan IP privat/loopback).

Endpoint aplikasimu wajib memvalidasi:
1. Header JWT `typ === "logout+jwt"`.
2. Signature JWT sah terhadap `/api/auth/jwks` Aegis.
3. `iss === SSO_ISSUER_URL`, `aud === SSO_CLIENT_ID`, dan token belum kedaluwarsa (`exp`).
4. Klaim `events` memuat key `"http://schemas.openid.net/event/backchannel-logout"`.
5. **Tidak boleh** ada klaim `nonce`.
6. Simpan `jti` di cache singkat (mis. 5 menit) untuk menolak *replay*.
7. Hapus/cabut sesi lokal berdasarkan `sid` (jika ada) dan/atau `sub` (`sso_sub`), lalu kembalikan HTTP `200` atau `204`.

Potongan kode lengkap Back-Channel Logout dan RFC 7662 Introspection untuk Laravel, Next.js, dan Golang tersedia siap salin pada tab **Integration Kit → Optional Security Hardening** di Aegis.

---

## 7. Langkah 5 — Strategi Migrasi Bertahap Tanpa Ganggu User

Agar transisi tim berjalan mulus tanpa *downtime*:

1. **Fase 1 — Portal Day-1 (Bookmark):** Daftarkan dulu aplikasi lama sebagai mode `Bookmark (Login Manual)` di Aegis agar semua anggota tim langsung mengenal semua aplikasi dari satu portal.
2. **Fase 2 — Coexistence (Jembatan Aktif):** Pasang route `/auth/sso/login` & `/auth/sso/callback` di aplikasi, lalu tambahkan tombol **"Masuk dengan Aegis"** di halaman login lama (form email+password lama masih tetap ada sebagai cadangan sementara). Ubah mode aplikasi di Aegis ke `OIDC SSO`.
3. **Fase 3 — Penautan Akun Lama:** Minta seluruh anggota tim masuk minimal 1 kali menggunakan tombol **"Masuk dengan Aegis"** agar kolom `sso_sub` semua akun lama otomatis tertaut.
4. **Fase 4 — Full Aegis:** Setelah semua user aktif memiliki `sso_sub`, nonaktifkan/hapus form password lokal di aplikasi tersebut sehingga seluruh kontrol akses, 2FA wajib, dan offboarding terpusat 100% di Aegis.

---

## 8. Langkah 6 — Uji Coba Lokal & Checklist QA Pra-Produksi

### Catatan Khusus Uji Coba di `localhost`
- Aegis memblokir Redirect URI `http://` ketika berjalan dengan `NODE_ENV=production`.
- Untuk menguji integrasi aplikasi lokal di `http://localhost:<PORT>`, jalankan Aegis dengan `NODE_ENV=development` (mis. lewat `npm run dev` lokal) sehingga `http://localhost` dan `http://127.0.0.1` diizinkan sebagai Redirect URI sementara.
- Di server produksi/staging, **wajib** kembali ke `NODE_ENV=production` dan seluruh URI wajib `https://`.

### Checklist QA Sebelum Go-Live

- [ ] **Login dari Portal (`/portal`):** klik kartu aplikasi → muncul layar *"Menyiapkan Sesi SSO..."* → otomatis masuk ke dashboard aplikasi tanpa mengetik password lagi.
- [ ] **Login Langsung (SP-Initiated):** buka URL aplikasi di tab Incognito → klik *"Masuk dengan Aegis"* → login + 2FA di Aegis → otomatis kembali masuk ke aplikasi.
- [ ] **Account Linking Akun Lama:** user yang sebelumnya sudah punya data di aplikasi tetap melihat data lamanya dan kolom `sso_sub` terisi.
- [ ] **Multi-Role Independen:** uji 1 akun dengan `app_role = admin` lalu ubah ke `member` di Aegis → login ulang → hak akses di aplikasi ikut berubah sesuai `app_role`.
- [ ] **Isolasi Akses:** akun yang **tidak ditugaskan** ke aplikasi (atau user eksternal di aplikasi `internal_only`) ditolak oleh Aegis dengan halaman `/access-denied`.
- [ ] **Mode Maintenance:** aktifkan status *Maintenance* di Aegis → user `member` ditahan di `/app-maintenance`, sedangkan user dengan `app_role = admin` tetap bisa masuk.
- [ ] **Logout:** klik Logout di aplikasi → sesi lokal hilang dan redirect ke `end_session_endpoint` Aegis berjalan mulus.
- [ ] **Back-Channel Logout (jika diaktifkan):** cabut akses user di Aegis → sesi lokal user di aplikasi ikut gugur; cek di `/admin/audit-logs` bahwa `oidc.backchannel_logout.sent` berstatus `success`.
- [ ] **Keamanan Secret:** pastikan `SSO_CLIENT_SECRET` tidak muncul di DevTools browser, source map, log aplikasi, maupun `git status`.

---

## 9. Troubleshooting Cepat

| Gejala / Error | Penyebab Paling Umum | Solusi |
| --- | --- | --- |
| `invalid_redirect_uri` | Redirect URI di `.env` aplikasi berbeda 1 karakter pun (trailing slash, `http` vs `https`, port) dengan yang didaftarkan di Aegis. | Samakan persis `SSO_REDIRECT_URI` di `.env` aplikasi dan daftar **Redirect URIs** pada `/admin/apps/[id]`. |
| Error `HTTPS` saat simpan Redirect URI | Aegis sedang berjalan dalam mode `NODE_ENV=production` sedangkan URI masih `http://localhost`. | Gunakan `https://` untuk staging/produksi, atau jalankan Aegis lokal dengan `NODE_ENV=development` saat testing di laptop. |
| `access_denied` / dialihkan ke `/access-denied` | User belum ditugaskan ke aplikasi (termasuk Super Admin Aegis!), akun eksternal mencoba masuk app `internal_only`, atau status akun `suspended`. | Tugaskan user/grup di `/admin/apps/[id]/access` dan cek kesesuaian `audience` aplikasi. |
| `invalid_scope` (`offline_access`) | Aplikasi meminta scope `offline_access` padahal opsi offline access aplikasi di Aegis nonaktif. | Hapus `offline_access` dari `SSO_SCOPES` (cukup `openid profile email`), atau aktifkan izin tersebut di Aegis jika memang dibutuhkan. |
| `Invalid OIDC state` atau `Invalid nonce` | Cookie sesi sementara hilang karena beda host (`localhost` vs `127.0.0.1`) atau `Secure` cookie dipasang di HTTP lokal. | Pastikan domain konsisten (`localhost` semua) dan set `cookie.secure` mengikuti `https://`. |
| `Token exchange failed (401)` | `SSO_CLIENT_ID` / `SSO_CLIENT_SECRET` salah, atau secret baru saja diputar di Aegis. | Verifikasi `SSO_CLIENT_ID` dan perbarui `SSO_CLIENT_SECRET` dari Aegis, lalu restart aplikasi klien. |
| Back-Channel Logout gagal `419` / `403` (Laravel) | Endpoint `POST /oidc/backchannel-logout` terkena proteksi CSRF middleware Laravel. | Kecualikan `oidc/backchannel-logout` dari middleware CSRF di `bootstrap/app.php` (autentikasi sudah dijamin lewat tanda tangan JWT `logout_token`). |
| Back-Channel Logout gagal karena redirect | Endpoint merespons `301`/`302` (mis. `http` → `https` atau trailing slash redirect). Aegis memakai `redirect: "error"`. | Daftarkan URL final yang langsung merespons `200`/`204` tanpa redirect. |
