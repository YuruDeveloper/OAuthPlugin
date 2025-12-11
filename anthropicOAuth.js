//@name anthropic_oauth
//@display-name Anthropic OAuth Provider
//@api 2.0
//@arg model string {{name::모델 선택}} {{description::사용할 Claude 모델을 선택하세요}} {{radio::Sonnet 4.5 (최신)|claude-sonnet-4-5-20250929,Opus 4.5|claude-opus-4-5-20251101,Haiku 4.5|claude-haiku-4-5-20251001}}
//@arg oauth_status string {{divider::OAuth 인증 설정}} {{name::인증 상태}} {{description::현재 OAuth 토큰 상태입니다}} {{placeholder::확인 중...}}
//@arg oauth_trigger string {{name::OAuth 인증 시작}} {{description::이 필드에 아무 값이나 입력하면 OAuth 인증이 시작됩니다}} {{placeholder::여기를 클릭하고 아무 값이나 입력 (예: start)}}

/**
 * Anthropic OAuth Provider Plugin (API 2.0)
 *
 * OAuth 2.0 인증을 사용하여 Anthropic Claude API에 연결하는 플러그인입니다.
 * - 토큰은 localStorage에 영구 저장됩니다
 * - 자동 토큰 갱신 지원
 * - PKCE 방식의 보안 인증
 */

(function() {
  'use strict';

  // ============================================================================
  // 상수 정의
  // ============================================================================

  const CONFIG = {
    // OAuth 설정
    CLIENT_ID: '9d1c250a-e61b-44d9-88ed-5944d1962f5e',
    REDIRECT_URI: 'https://console.anthropic.com/oauth/code/callback',
    AUTH_URL: 'https://claude.ai/oauth/authorize',
    TOKEN_URL: 'https://console.anthropic.com/v1/oauth/token',
    API_URL: 'https://api.anthropic.com/v1/messages',

    // OAuth scope
    SCOPE: 'org:create_api_key user:profile user:inference',

    // API 설정
    ANTHROPIC_VERSION: '2023-06-01',
    ANTHROPIC_BETA: 'oauth-2025-04-20,claude-code-20250219,interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14',
    DEFAULT_MODEL: 'claude-sonnet-4-5-20250929',
    DEFAULT_MAX_TOKENS: 4096,

    // LocalStorage 키
    STORAGE_KEYS: {
      ACCESS_TOKEN: 'anthropic_oauth_access_token',
      TOKEN_EXPIRY: 'anthropic_oauth_token_expiry',
      REFRESH_TOKEN: 'anthropic_oauth_refresh_token',
      PKCE_VERIFIER: 'anthropic_oauth_pkce_verifier'
    },

    // 플러그인 argument 키
    ARG_KEYS: {
      MODEL: 'anthropic_oauth::model',
      STATUS: 'anthropic_oauth::oauth_status',
      TRIGGER: 'anthropic_oauth::oauth_trigger'
    }
  };

  // ============================================================================
  // 유틸리티 함수
  // ============================================================================

  /**
   * Base64url 인코딩 (URL-safe)
   */
  function base64urlEncode(buffer) {
    return btoa(String.fromCharCode.apply(null, buffer))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }

  /**
   * PKCE verifier와 challenge 생성
   */
  async function generatePKCE() {
    const array = new Uint8Array(32);
    crypto.getRandomValues(array);
    const verifier = base64urlEncode(array);

    const encoder = new TextEncoder();
    const data = encoder.encode(verifier);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const challenge = base64urlEncode(new Uint8Array(hashBuffer));

    return { verifier, challenge };
  }

  /**
   * API 요청 헤더 생성
   */
  function createApiHeaders(accessToken) {
    return {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${accessToken}`,
      'anthropic-version': CONFIG.ANTHROPIC_VERSION,
      'anthropic-beta': CONFIG.ANTHROPIC_BETA
    };
  }

  // ============================================================================
  // 토큰 관리
  // ============================================================================

  /**
   * 토큰 저장
   */
  function saveTokens(tokenData) {
    const { STORAGE_KEYS } = CONFIG;

    localStorage.setItem(STORAGE_KEYS.ACCESS_TOKEN, tokenData.access_token);
    localStorage.setItem(
      STORAGE_KEYS.TOKEN_EXPIRY,
      (Date.now() + tokenData.expires_in * 1000).toString()
    );

    if (tokenData.refresh_token) {
      localStorage.setItem(STORAGE_KEYS.REFRESH_TOKEN, tokenData.refresh_token);
    }
  }

  /**
   * 유효한 액세스 토큰 가져오기 (필요시 자동 갱신)
   */
  async function getAccessToken() {
    const { STORAGE_KEYS } = CONFIG;
    const savedToken = localStorage.getItem(STORAGE_KEYS.ACCESS_TOKEN);
    const tokenExpiry = localStorage.getItem(STORAGE_KEYS.TOKEN_EXPIRY);

    // 토큰이 유효하면 반환
    if (savedToken && tokenExpiry && Date.now() < parseInt(tokenExpiry)) {
      return savedToken;
    }

    // 만료되었으면 갱신
    return await refreshAccessToken();
  }

  /**
   * 리프레시 토큰으로 액세스 토큰 갱신
   */
  async function refreshAccessToken() {
    const { STORAGE_KEYS, TOKEN_URL, CLIENT_ID } = CONFIG;
    const refreshToken = localStorage.getItem(STORAGE_KEYS.REFRESH_TOKEN);

    if (!refreshToken) {
      throw new Error('No refresh token found. Please authenticate first.');
    }

    const response = await nativeFetch(TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: CLIENT_ID
      })
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Token refresh failed: ${response.status} - ${errorText}`);
    }

    const tokenData = await response.json();
    saveTokens(tokenData);

    return tokenData.access_token;
  }

  /**
   * Authorization code를 토큰으로 교환
   */
  async function exchangeCodeForToken(codeWithState) {
    const { STORAGE_KEYS, TOKEN_URL, CLIENT_ID, REDIRECT_URI } = CONFIG;
    const [code, state] = codeWithState.split('#');
    const verifier = localStorage.getItem(STORAGE_KEYS.PKCE_VERIFIER);

    if (!verifier) {
      throw new Error('PKCE verifier not found. Please restart the OAuth flow.');
    }

    const response = await nativeFetch(TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        state,
        grant_type: 'authorization_code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier
      })
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Token exchange failed: ${response.status} - ${errorText}`);
    }

    const tokenData = await response.json();
    saveTokens(tokenData);

    // PKCE verifier 삭제 (보안)
    localStorage.removeItem(STORAGE_KEYS.PKCE_VERIFIER);

    console.log('OAuth tokens saved successfully');
  }

  // ============================================================================
  // OAuth UI
  // ============================================================================

  /**
   * OAuth 인증 UI 생성 및 표시
   */
  async function startOAuthFlow() {
    const { STORAGE_KEYS, AUTH_URL, CLIENT_ID, REDIRECT_URI, SCOPE } = CONFIG;
    const pkce = await generatePKCE();

    // PKCE verifier 저장
    localStorage.setItem(STORAGE_KEYS.PKCE_VERIFIER, pkce.verifier);

    // OAuth URL 생성
    const authUrl = new URL(AUTH_URL);
    authUrl.searchParams.set('code', 'true');
    authUrl.searchParams.set('client_id', CLIENT_ID);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('redirect_uri', REDIRECT_URI);
    authUrl.searchParams.set('scope', SCOPE);
    authUrl.searchParams.set('code_challenge', pkce.challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('state', pkce.verifier);

    // UI 생성
    const oauthDiv = document.createElement('div');
    oauthDiv.id = 'anthropic-oauth-div';
    Object.assign(oauthDiv.style, {
      position: 'fixed',
      top: '0',
      left: '0',
      width: '100%',
      height: '100%',
      backgroundColor: 'rgba(0,0,0,0.8)',
      zIndex: '9999',
      display: 'flex',
      justifyContent: 'center',
      alignItems: 'center'
    });

    oauthDiv.innerHTML = `
      <div style="font-family: sans-serif; padding: 40px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border-radius: 10px; max-width: 600px;">
        <div style="background: rgba(255, 255, 255, 0.1); padding: 30px; border-radius: 10px; backdrop-filter: blur(10px);">
          <h1 style="margin-top: 0;">Anthropic OAuth 인증</h1>
          <p style="font-size: 16px; line-height: 1.6;">
            아래 버튼을 클릭하여 Anthropic 계정으로 인증하세요.
          </p>
          <div style="margin: 30px 0;">
            <a href="${authUrl}" target="_blank" style="display: inline-block; padding: 15px 30px; background: white; color: #667eea; text-decoration: none; border-radius: 5px; font-weight: bold; font-size: 16px;">
              Anthropic으로 인증
            </a>
          </div>
          <div style="margin-top: 30px; padding: 20px; background: rgba(0, 0, 0, 0.2); border-radius: 5px;">
            <p style="margin: 0 0 10px 0; font-weight: bold;">인증 후:</p>
            <p style="margin: 5px 0; font-size: 14px;">1. 리다이렉트된 URL을 복사하세요</p>
            <p style="margin: 5px 0; font-size: 14px;">2. 아래에 전체 URL을 붙여넣으세요:</p>
            <input type="text" id="redirect-url-input" placeholder="https://console.anthropic.com/oauth/code/callback?code=..."
              style="width: 100%; padding: 10px; margin: 10px 0; border: none; border-radius: 3px; box-sizing: border-box; font-size: 14px;">
            <button id="submit-code-btn" style="padding: 10px 20px; background: #4CAF50; color: white; border: none; border-radius: 3px; cursor: pointer; font-size: 14px; font-weight: bold;">
              제출
            </button>
          </div>
          <button id="close-oauth-btn" style="margin-top: 20px; padding: 10px 20px; background: rgba(255, 255, 255, 0.2); color: white; border: none; border-radius: 3px; cursor: pointer; font-size: 14px;">
            닫기
          </button>
        </div>
      </div>
    `;

    document.body.appendChild(oauthDiv);

    // 이벤트 핸들러
    oauthDiv.querySelector('#submit-code-btn').addEventListener('click', async () => {
      const code = oauthDiv.querySelector('#redirect-url-input').value.trim();
      if (!code) {
        alert('리다이렉트 URL을 입력하세요');
        return;
      }

      try {
        await exchangeCodeForToken(code);
        alert('인증 성공!');
        oauthDiv.remove();
      } catch (error) {
        alert(`인증 실패: ${error.message}`);
        console.error('OAuth error:', error);
      }
    });

    oauthDiv.querySelector('#close-oauth-btn').addEventListener('click', () => {
      oauthDiv.remove();
    });
  }

  // ============================================================================
  // API 호출
  // ============================================================================

  /**
   * Claude API 메시지 포맷 변환
   */
  function convertToClaude3Format(messages) {
    const claudeMessages = [];
    let systemPrompt = '';

    for (const msg of messages) {
      if (msg.role === 'system') {
        systemPrompt += (systemPrompt ? '\n\n' : '') + msg.content;
      } else if (msg.role === 'user' || msg.role === 'assistant') {
        const lastMsg = claudeMessages[claudeMessages.length - 1];

        // 같은 role이 연속되면 합치기
        if (lastMsg && lastMsg.role === msg.role) {
          lastMsg.content += '\n\n' + msg.content;
        } else {
          claudeMessages.push({ role: msg.role, content: msg.content });
        }
      }
    }

    // Claude는 user 메시지로 시작해야 함
    if (claudeMessages.length === 0 || claudeMessages[0].role !== 'user') {
      claudeMessages.unshift({ role: 'user', content: 'Start' });
    }

    return {
      messages: claudeMessages,
      system: systemPrompt || undefined
    };
  }

  /**
   * API 요청 바디 구성
   */
  function buildRequestBody(args, modelName, messages, system) {
    const requestBody = {
      model: modelName,
      messages,
      max_tokens: args.max_tokens || CONFIG.DEFAULT_MAX_TOKENS,
      stream: false
    };

    if (system) {
      requestBody.system = system;
    }

    // temperature와 top_p는 동시 사용 불가
    if (args.temperature !== undefined) {
      requestBody.temperature = args.temperature;
    } else if (args.top_p !== undefined) {
      requestBody.top_p = args.top_p;
    }

    if (args.top_k !== undefined) {
      requestBody.top_k = args.top_k;
    }

    return requestBody;
  }

  /**
   * Claude API 호출
   */
  async function callClaudeAPI(accessToken, requestBody, abortSignal) {
    const response = await nativeFetch(CONFIG.API_URL, {
      method: 'POST',
      headers: createApiHeaders(accessToken),
      body: JSON.stringify(requestBody),
      signal: abortSignal
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`API request failed: ${response.status} - ${errorText}`);
    }

    const data = await response.json();
    const content = data.content.find(c => c.type === 'text')?.text || '';

    return content;
  }

  // ============================================================================
  // Provider 등록
  // ============================================================================

  addProvider('AnthropicOAuth', async (args, abortSignal) => {
    try {
      // 액세스 토큰 가져오기
      let accessToken;
      try {
        accessToken = await getAccessToken();
      } catch (error) {
        await startOAuthFlow();
        return {
          success: false,
          content: `OAuth 인증이 필요합니다. 인증을 완료하세요. 오류: ${error.message}`
        };
      }

      // 모델 선택
      const modelName = getArg(CONFIG.ARG_KEYS.MODEL) || CONFIG.DEFAULT_MODEL;

      // 메시지 포맷 변환
      const { messages, system } = convertToClaude3Format(args.prompt_chat);

      // 요청 바디 구성
      const requestBody = buildRequestBody(args, modelName, messages, system);

      // API 호출
      try {
        const content = await callClaudeAPI(accessToken, requestBody, abortSignal);
        return { success: true, content };
      } catch (error) {
        // 401 에러면 토큰 갱신 후 재시도
        if (error.message.includes('401')) {
          try {
            accessToken = await refreshAccessToken();
            const content = await callClaudeAPI(accessToken, requestBody, abortSignal);
            return { success: true, content };
          } catch (refreshError) {
            await startOAuthFlow();
            return {
              success: false,
              content: `인증 실패. 재인증이 필요합니다. 오류: ${refreshError.message}`
            };
          }
        }
        throw error;
      }

    } catch (error) {
      console.error('Provider error:', error);
      return {
        success: false,
        content: `오류: ${error.message}`
      };
    }
  });

  // ============================================================================
  // OAuth 상태 관리
  // ============================================================================

  let lastOAuthTriggerValue = '';

  /**
   * OAuth 상태 업데이트
   */
  function updateOAuthStatus() {
    const { STORAGE_KEYS, ARG_KEYS } = CONFIG;
    const accessToken = localStorage.getItem(STORAGE_KEYS.ACCESS_TOKEN);
    const tokenExpiry = localStorage.getItem(STORAGE_KEYS.TOKEN_EXPIRY);

    let status;
    if (accessToken && tokenExpiry && Date.now() < parseInt(tokenExpiry)) {
      const expiryDate = new Date(parseInt(tokenExpiry));
      status = `✅ 인증됨 (만료: ${expiryDate.toLocaleString()})`;
    } else if (accessToken) {
      status = '⚠️ 토큰 만료됨 (재인증 필요)';
    } else {
      status = '❌ 인증되지 않음';
    }

    setArg(ARG_KEYS.STATUS, status);
  }

  /**
   * OAuth 트리거 모니터링
   */
  setInterval(() => {
    updateOAuthStatus();

    const currentValue = getArg(CONFIG.ARG_KEYS.TRIGGER);

    if (currentValue && currentValue !== lastOAuthTriggerValue) {
      lastOAuthTriggerValue = currentValue;
      startOAuthFlow();

      // 트리거 필드 초기화
      setTimeout(() => {
        setArg(CONFIG.ARG_KEYS.TRIGGER, '');
        lastOAuthTriggerValue = '';
      }, 1000);
    }
  }, 1000);

  // 초기화
  updateOAuthStatus();
  console.log('Anthropic OAuth Provider registered successfully');
  console.log('Use "AnthropicOAuth" as your AI provider');

})();
