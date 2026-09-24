import axios, {
    AxiosInstance,
    AxiosRequestConfig,
    AxiosResponse,
    RawAxiosRequestHeaders
} from 'axios';
import { wrapper } from 'axios-cookiejar-support';
import { DateTime } from 'luxon';
import OAuth from 'oauth-1.0a';
import qs from 'qs';
import { CookieJar } from 'tough-cookie';
import { UrlClass } from '../garmin/UrlClass';
import {
    IOauth1,
    IOauth1Consumer,
    IOauth1Token,
    IOauth2Token
} from '../garmin/types';
const crypto = require('crypto');

const USER_AGENT_CONNECTMOBILE = 'com.garmin.android.apps.connectmobile';

/** Browser-like headers for SSO pages (mimics a mobile WebView). */
const SSO_PAGE_HEADERS = {
    'User-Agent':
        'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Dest': 'document'
};

const CLIENT_ID = 'GCM_ANDROID_DARK';
const SSO_SUCCESSFUL = 'SUCCESSFUL';
const SSO_MFA_REQUIRED = 'MFA_REQUIRED';

const OAUTH_CONSUMER_URL =
    'https://thegarth.s3.amazonaws.com/oauth_consumer.json';
//  refresh token
let isRefreshing = false;
let refreshSubscribers: ((token: string) => void)[] = [];

/** SSO JSON response shape from the mobile login API. */
interface SsoResponse {
    serviceTicketId?: string;
    responseStatus?: {
        type?: string;
        message?: string;
    };
    customerMfaInfo?: {
        mfaLastMethodUsed?: string;
    };
}

/**
 * Result returned by login() — either a successful login or
 * an indication that MFA verification is required.
 */
export type LoginResult =
    | { type: 'success' }
    | { type: 'mfa_required'; loginParams: Record<string, string> };

export class HttpClient {
    client: AxiosInstance;
    url: UrlClass;
    oauth1Token: IOauth1Token | undefined;
    oauth2Token: IOauth2Token | undefined;
    OAUTH_CONSUMER: IOauth1Consumer | undefined;
    /** Stored between login() and verifyMfa() for the MFA flow. */
    private _pendingLoginParams: Record<string, string> | undefined;
    /** MFA method detected from the login response (e.g. 'email', 'sms'). */
    private _pendingMfaMethod: string | undefined;

    constructor(url: UrlClass) {
        this.url = url;
        const jar = new CookieJar();
        this.client = wrapper(axios.create({ jar }));
        this.client.interceptors.response.use(
            (response) => response,
            async (error) => {
                const originalRequest = error.config;
                // console.log('originalRequest:', originalRequest)
                // Auto Refresh token
                if (
                    error?.response?.status === 401 &&
                    !originalRequest?._retry
                ) {
                    if (!this.oauth2Token) {
                        return;
                    }
                    if (isRefreshing) {
                        try {
                            const token = await new Promise<string>(
                                (resolve) => {
                                    refreshSubscribers.push((token) => {
                                        resolve(token);
                                    });
                                }
                            );
                            originalRequest.headers.Authorization = `Bearer ${token}`;
                            return this.client(originalRequest);
                        } catch (err) {
                            console.log('err:', err);
                            return Promise.reject(err);
                        }
                    }

                    originalRequest._retry = true;
                    isRefreshing = true;
                    console.log('interceptors: refreshOauth2Token start');
                    await this.refreshOauth2Token();
                    console.log('interceptors: refreshOauth2Token end');
                    isRefreshing = false;
                    refreshSubscribers.forEach((subscriber) =>
                        subscriber(this.oauth2Token!.access_token)
                    );
                    refreshSubscribers = [];
                    originalRequest.headers.Authorization = `Bearer ${
                        this.oauth2Token!.access_token
                    }`;
                    return this.client(originalRequest);
                }
                if (axios.isAxiosError(error)) {
                    if (error?.response) this.handleError(error?.response);
                }
                throw error;
            }
        );
        this.client.interceptors.request.use(async (config) => {
            if (this.oauth2Token) {
                config.headers.Authorization =
                    'Bearer ' + this.oauth2Token.access_token;
            }
            return config;
        });
    }

    async fetchOauthConsumer() {
        const response = await axios.get(OAUTH_CONSUMER_URL);
        this.OAUTH_CONSUMER = {
            key: response.data.consumer_key,
            secret: response.data.consumer_secret
        };
    }

    async checkTokenVaild() {
        if (this.oauth2Token) {
            if (this.oauth2Token.expires_at < DateTime.now().toSeconds()) {
                console.error('Token expired!');
                await this.refreshOauth2Token();
            }
        }
    }

    async get<T>(url: string, config?: AxiosRequestConfig<any>): Promise<T> {
        const response = await this.client.get<T>(url, config);
        return response?.data;
    }

    async post<T, R = any>(
        url: string,
        data: R,
        config?: AxiosRequestConfig<any>
    ): Promise<T> {
        const response = await this.client.post<T>(url, data, config);
        return response?.data;
    }

    async put<T, R = any>(
        url: string,
        data: R,
        config?: AxiosRequestConfig<any>
    ): Promise<T> {
        const response = await this.client.put<T>(url, data, config);
        return response?.data;
    }

    async delete<T>(url: string, config?: AxiosRequestConfig<any>): Promise<T> {
        const response = await this.client.post<T>(url, null, {
            ...config,
            headers: {
                ...config?.headers,
                'X-Http-Method-Override': 'DELETE'
            }
        });
        return response?.data;
    }

    setCommonHeader(headers: RawAxiosRequestHeaders): void {
        Object.entries(headers).forEach(([key, headerValue]) => {
            this.client.defaults.headers.common[key] = headerValue;
        });
    }

    handleError(response: AxiosResponse): void {
        this.handleHttpError(response);
    }

    handleHttpError(response: AxiosResponse): void {
        const { status, statusText, data } = response;
        const msg = `ERROR: (${status}), ${statusText}, ${JSON.stringify(
            data
        )}`;
        console.error(msg);
        throw new Error(msg);
    }

    /**
     * Login to Garmin Connect using the mobile JSON API.
     *
     * This mirrors the flow used by garth (Python):
     *   1. GET the mobile sign-in page to set SSO cookies
     *   2. POST credentials to the mobile login API (returns JSON)
     *   3. If SUCCESSFUL → get OAuth1 → exchange for OAuth2
     *   4. If MFA_REQUIRED → return early so the caller can collect the
     *      MFA code and call `verifyMfa()` to finish
     *
     * @param username  Garmin Connect email
     * @param password  Garmin Connect password
     * @returns LoginResult indicating success or MFA required
     */
    async login(username: string, password: string): Promise<LoginResult> {
        await this.fetchOauthConsumer();

        const loginParams: Record<string, string> = {
            clientId: CLIENT_ID,
            locale: 'en-US',
            service: this.url.MOBILE_SERVICE_URL
        };

        // Step 1: Set SSO cookies by visiting the mobile sign-in page
        await this.client.get(this.url.MOBILE_SIGNIN_URL, {
            params: { clientId: CLIENT_ID },
            headers: { ...SSO_PAGE_HEADERS, 'Sec-Fetch-Site': 'none' }
        });

        // Step 2: Submit credentials via the mobile JSON API
        const loginResponse = await this.client.post<SsoResponse>(
            this.url.MOBILE_LOGIN_API,
            {
                username,
                password,
                rememberMe: false,
                captchaToken: ''
            },
            {
                params: loginParams,
                headers: {
                    'Content-Type': 'application/json',
                    ...SSO_PAGE_HEADERS
                }
            }
        );

        const respData = loginResponse?.data ?? loginResponse;
        const respType = (respData as SsoResponse)?.responseStatus?.type;

        if (respType === SSO_SUCCESSFUL) {
            const ticket = (respData as SsoResponse).serviceTicketId;
            if (!ticket) {
                throw new Error(
                    'Login succeeded but no service ticket returned'
                );
            }
            await this.completeLogin(ticket);
            return { type: 'success' };
        }

        if (respType === SSO_MFA_REQUIRED) {
            // Store loginParams so verifyMfa() can reuse them
            this._pendingLoginParams = loginParams;
            // Detect MFA method from the login response (e.g. 'email', 'sms')
            this._pendingMfaMethod =
                (respData as SsoResponse)?.customerMfaInfo?.mfaLastMethodUsed ??
                'email';
            return { type: 'mfa_required', loginParams };
        }

        // Unexpected response
        const message =
            (respData as SsoResponse)?.responseStatus?.message ?? '';
        const detail = respType
            ? `${respType}: ${message}`
            : JSON.stringify(respData);
        throw new Error(`SSO login failed: ${detail}`);
    }

    /**
     * Complete MFA verification and finish login.
     *
     * Call this after `login()` returns `{ type: 'mfa_required' }`.
     *
     * @param mfaCode  The verification code from email/SMS
     */
    async verifyMfa(mfaCode: string): Promise<void> {
        if (!this._pendingLoginParams) {
            throw new Error('No pending MFA login. Call login() first.');
        }

        const loginParams = this._pendingLoginParams;

        const mfaMethod = this._pendingMfaMethod ?? 'email';

        const verifyResponse = await this.client.post<SsoResponse>(
            this.url.MOBILE_MFA_VERIFY_API,
            {
                mfaMethod,
                mfaVerificationCode: mfaCode,
                rememberMyBrowser: false,
                reconsentList: [],
                mfaSetup: false
            },
            {
                params: loginParams,
                headers: {
                    'Content-Type': 'application/json',
                    ...SSO_PAGE_HEADERS
                }
            }
        );

        const respData = verifyResponse?.data ?? verifyResponse;
        const respType = (respData as SsoResponse)?.responseStatus?.type;

        if (respType !== SSO_SUCCESSFUL) {
            const message =
                (respData as SsoResponse)?.responseStatus?.message ?? '';
            const detail = respType
                ? `${respType}: ${message}`
                : JSON.stringify(respData);
            throw new Error(`MFA verification failed: ${detail}`);
        }

        const ticket = (respData as SsoResponse).serviceTicketId;
        if (!ticket) {
            throw new Error(
                'MFA verification succeeded but no service ticket returned'
            );
        }

        this._pendingLoginParams = undefined;
        this._pendingMfaMethod = undefined;
        await this.completeLogin(ticket);
    }

    /**
     * Given a service ticket, obtain OAuth1 + OAuth2 tokens.
     *
     * Mirrors garth's _complete_login:
     *   1. Best-effort GET /portal/sso/embed to set Cloudflare LB cookie
     *   2. Get OAuth1 token via preauthorized endpoint
     *   3. Exchange OAuth1 for OAuth2 (with audience param on login)
     */
    private async completeLogin(ticket: string): Promise<void> {
        // Set Cloudflare load-balancer cookie (__cflb) — best-effort.
        // Uses a plain axios call to avoid the interceptor's console.error
        // since Cloudflare often blocks this with 403/challenge pages.
        try {
            await axios.get(this.url.PORTAL_SSO_EMBED, {
                headers: {
                    ...SSO_PAGE_HEADERS,
                    'Sec-Fetch-Site': 'same-origin'
                },
                jar: (this.client.defaults as any).jar
            });
            console.log('🔑 portal/sso/embed: OK (LB cookie set)');
        } catch {
            console.log(
                '🔑 portal/sso/embed: blocked by Cloudflare (non-critical)'
            );
        }

        console.log('🔑 Getting OAuth1 token...');
        const oauth1 = await this.getOauth1Token(ticket);
        console.log('🔑 OAuth1 token obtained, exchanging for OAuth2...');
        await this.exchange(oauth1, true);
        console.log('🔑 OAuth2 token obtained — login complete');
    }

    async refreshOauth2Token() {
        if (!this.OAUTH_CONSUMER) {
            await this.fetchOauthConsumer();
        }
        if (!this.oauth2Token || !this.oauth1Token) {
            throw new Error('No Oauth2Token or Oauth1Token');
        }
        const oauth1 = {
            oauth: this.getOauthClient(this.OAUTH_CONSUMER!),
            token: this.oauth1Token
        };
        await this.exchange(oauth1);
        console.log('Oauth2 token refreshed!');
    }

    async getOauth1Token(ticket: string): Promise<IOauth1> {
        if (!this.OAUTH_CONSUMER) {
            throw new Error('No OAUTH_CONSUMER');
        }
        const params = {
            ticket,
            'login-url': this.url.MOBILE_SERVICE_URL,
            'accepts-mfa-tokens': true
        };
        const url = `${this.url.OAUTH_URL}/preauthorized?${qs.stringify(
            params
        )}`;

        const oauth = this.getOauthClient(this.OAUTH_CONSUMER);

        const step4RequestData = {
            url: url,
            method: 'GET'
        };
        const headers = oauth.toHeader(oauth.authorize(step4RequestData));
        // console.log('getOauth1Token - headers:', headers);

        const response = await this.get<string>(url, {
            headers: {
                ...headers,
                'User-Agent': USER_AGENT_CONNECTMOBILE
            }
        });
        // console.log('getOauth1Token - response:', response);
        const token = qs.parse(response) as unknown as IOauth1Token;
        // console.log('getOauth1Token - token:', token);
        this.oauth1Token = token;
        return { token, oauth };
    }

    getOauthClient(consumer: IOauth1Consumer): OAuth {
        const oauth = new OAuth({
            consumer: consumer,
            signature_method: 'HMAC-SHA1',
            hash_function(base_string: string, key: string) {
                return crypto
                    .createHmac('sha1', key)
                    .update(base_string)
                    .digest('base64');
            }
        });
        return oauth;
    }
    /**
     * Exchange OAuth1 token for OAuth2 token.
     *
     * @param oauth1  The OAuth1 credentials
     * @param login   When true (initial login), sends `audience` in the POST
     *                body as required by Garmin's Android flow.
     */
    async exchange(oauth1: IOauth1, login = false) {
        const token = {
            key: oauth1.token.oauth_token,
            secret: oauth1.token.oauth_token_secret
        };

        const baseUrl = `${this.url.OAUTH_URL}/exchange/user/2.0`;
        const requestData = {
            url: baseUrl,
            method: 'POST',
            data: null
        };

        const step5AuthData = oauth1.oauth.authorize(requestData, token);
        const url = `${baseUrl}?${qs.stringify(step5AuthData)}`;
        this.oauth2Token = undefined;

        // On initial login, include audience and optional mfa_token
        const body = login
            ? qs.stringify({
                  audience: 'GARMIN_CONNECT_MOBILE_ANDROID_DI',
                  ...(oauth1.token.mfa_token
                      ? { mfa_token: oauth1.token.mfa_token }
                      : {})
              })
            : null;

        const response = await this.post<IOauth2Token>(url, body, {
            headers: {
                'User-Agent': USER_AGENT_CONNECTMOBILE,
                'Content-Type': 'application/x-www-form-urlencoded'
            }
        });
        this.oauth2Token = this.setOauth2TokenExpiresAt(response);
    }

    setOauth2TokenExpiresAt(token: IOauth2Token): IOauth2Token {
        // human readable date
        token['last_update_date'] = DateTime.now().toLocal().toString();
        token['expires_date'] = DateTime.fromSeconds(
            DateTime.now().toSeconds() + token['expires_in']
        )
            .toLocal()
            .toString();
        // timestamp for check expired
        token['expires_at'] = DateTime.now().toSeconds() + token['expires_in'];
        token['refresh_token_expires_at'] =
            DateTime.now().toSeconds() + token['refresh_token_expires_in'];
        return token;
    }
}
