/**
 * ============================================================
 *  IES SSO - Libreria de Single Sign-On
 *  Para integrar con el Gestor de Acceso del IES Virgen de Villadiego
 *  
 *  USO: <script src="ies-sso.js"></script>
 *  
 *  La libreria se auto-inicializa, detecta el token SSO en la URL,
 *  valida la sesion en Firestore y expone la info del usuario.
 *  
 *  Opcionalmente, usa atributos data-sso-* en tu HTML para
 *  mostrar/ocultar elementos segun el perfil del usuario.
 * ============================================================
 */

(function() {
    'use strict';

    // ============================================================
    //  CONFIGURACION FIREBASE (mismo proyecto que el Gestor)
    // ============================================================
    const FIREBASE_CONFIG = {
        apiKey: "AIzaSyDLq-28-UdAJSqMJOFh5Xsj6UvPZ3HNA4w",
        authDomain: "gestionreducciones.firebaseapp.com",
        databaseURL: "https://gestionreducciones-default-rtdb.europe-west1.firebasedatabase.app",
        projectId: "gestionreducciones",
        storageBucket: "gestionreducciones.firebasestorage.app",
        messagingSenderId: "1057236051663",
        appId: "1:1057236051663:web:6eb444e8f455eec56fb9ba"
    };

    const SSO_COLLECTION = "iesGestorAcceso_sessions";
    const LOCAL_STORAGE_KEY = "ies_sso_session";

    // ============================================================
    //  MAPEO DE PERFILES A ROLES INTERNOS
    //  Personalizable: sobreescribe IES_SSO_CONFIG.ROLE_MAP antes
    //  de que se cargue la libreria, o usa IES_SSO.setRoleMap()
    // ============================================================
    const DEFAULT_ROLE_MAP = {
        "Administrador":     "admin",
        "Todo Acceso":       "admin",
        "Director":          "admin",
        "Jefe Dept.":        "editor",
        "Solo Departamento": "editor",
        "Profesor":          "user",
        "Solo IES":          "user",
        "Solo Tecnologia":   "user",
        "Alumno":            "viewer",
        "Invitado":          "viewer"
    };

    // Jerarquia de roles: admin > editor > user > viewer > none
    const ROLE_HIERARCHY = ["none", "viewer", "user", "editor", "admin"];

    function roleLevel(role) {
        const idx = ROLE_HIERARCHY.indexOf(role);
        return idx >= 0 ? idx : 0;
    }

    // ============================================================
    //  ESTADO INTERNO
    // ============================================================
    let db = null;
    let firebaseReady = false;
    let sessionData = null;
    let roleMap = { ...DEFAULT_ROLE_MAP };
    let onReadyCallbacks = [];
    let initStarted = false;

    // ============================================================
    //  OBJETO PUBLICO IES_SSO
    // ============================================================
    window.IES_SSO = {
        /** Usuario SSO actual (null si no autenticado) */
        user: null,

        /** Si la libreria ya se ha inicializado */
        ready: false,

        /** Si el usuario viene del Gestor de Acceso via SSO */
        isFromGestor: false,

        /** Nombre del perfil SSO (ej: "Profesor", "Director") */
        profileName: null,

        /** Rol interno derivado del perfil (ej: "admin", "user") */
        role: null,

        /** Lista de nombres de apps permitidas */
        allowedApps: [],

        /** Lista de IDs de apps permitidas */
        allowedAppIds: [],

        /**
         * Establece un mapeo personalizado de perfiles a roles.
         * Debe llamarse DESPUES de cargar la libreria.
         * @param {Object} map - Ej: { "Director": "admin", "Profesor": "user" }
         */
        setRoleMap: function(map) {
            Object.assign(roleMap, map);
            if (this.profileName) {
                this.role = roleMap[this.profileName] || "viewer";
                this._applyPermissions();
            }
        },

        /**
         * Verifica si el usuario actual tiene al menos el rol indicado.
         * @param {string} requiredRole - "admin", "editor", "user", "viewer"
         * @returns {boolean}
         */
        hasRole: function(requiredRole) {
            if (!this.user) return false;
            if (this.user.isAdmin) return true;
            return roleLevel(this.role) >= roleLevel(requiredRole);
        },

        /**
         * Verifica si el usuario tiene acceso a una app por nombre o ID.
         * @param {string} appIdOrName - ID o nombre de la app
         * @returns {boolean}
         */
        hasAccess: function(appIdOrName) {
            if (!this.user) return false;
            if (this.user.isAdmin) return true;
            return this.allowedAppIds.includes(appIdOrName) ||
                   this.allowedApps.includes(appIdOrName);
        },

        /**
         * Registra un callback para cuando el SSO este listo.
         * Si ya esta listo, se ejecuta inmediatamente.
         * @param {Function} callback - funcion(session)
         */
        onReady: function(callback) {
            if (this.ready) {
                callback(this.user);
            } else {
                onReadyCallbacks.push(callback);
            }
        },

        /**
         * Cierra la sesion SSO localmente.
         * No cierra la sesion en el Gestor, solo en esta PWA.
         */
        logout: function() {
            this.user = null;
            this.profileName = null;
            this.role = null;
            this.allowedApps = [];
            this.allowedAppIds = [];
            this.isFromGestor = false;
            localStorage.removeItem(LOCAL_STORAGE_KEY);
            this._applyPermissions();
            document.dispatchEvent(new CustomEvent('ies-sso-logout'));
        },

        /**
         * Vuelve a aplicar permisos sobre los elementos data-sso-*.
         * Util si se anaden elementos dinamicamente al DOM.
         */
        refresh: function() {
            this._applyPermissions();
        },

        // ---- METODOS INTERNOS ----

        /** Aplica permisos ocultando/mostrando elementos con data-sso-* */
        _applyPermissions: function() {
            // data-sso-min-role="admin" -> ocultar si el rol es menor
            document.querySelectorAll('[data-sso-min-role]').forEach(el => {
                const required = el.getAttribute('data-sso-min-role');
                el.style.display = this.hasRole(required) ? '' : 'none';
            });

            // data-sso-profile="Director,Profesor" -> mostrar solo si el perfil coincide
            document.querySelectorAll('[data-sso-profile]').forEach(el => {
                const profiles = el.getAttribute('data-sso-profile').split(',').map(p => p.trim());
                el.style.display = profiles.includes(this.profileName) ? '' : 'none';
            });

            // data-sso-access="NombreApp" -> mostrar solo si tiene acceso
            document.querySelectorAll('[data-sso-access]').forEach(el => {
                const appName = el.getAttribute('data-sso-access');
                el.style.display = this.hasAccess(appName) ? '' : 'none';
            });

            // data-sso-hide-if-auth -> ocultar si hay sesion SSO
            document.querySelectorAll('[data-sso-hide-if-auth]').forEach(el => {
                el.style.display = this.user ? 'none' : '';
            });

            // data-sso-show-if-auth -> mostrar solo si hay sesion SSO
            document.querySelectorAll('[data-sso-show-if-auth]').forEach(el => {
                el.style.display = this.user ? '' : 'none';
            });

            // data-sso-if-admin -> mostrar solo si es admin
            document.querySelectorAll('[data-sso-if-admin]').forEach(el => {
                el.style.display = (this.user && this.user.isAdmin) ? '' : 'none';
            });
        },

        /** Rellena los campos data-sso-field con datos del usuario */
        _fillFields: function() {
            document.querySelectorAll('[data-sso-field]').forEach(el => {
                const field = el.getAttribute('data-sso-field');
                const value = this.user ? (this.user[field] || '') : '';
                if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
                    el.value = value;
                } else {
                    el.textContent = value;
                }
            });
        }
    };

    // ============================================================
    //  CARGA DINAMICA DE FIREBASE SDK
    // ============================================================
    function loadScript(src) {
        return new Promise((resolve, reject) => {
            if (document.querySelector('script[src="' + src + '"]')) {
                resolve();
                return;
            }
            const s = document.createElement('script');
            s.src = src;
            s.onload = resolve;
            s.onerror = () => reject(new Error('No se pudo cargar: ' + src));
            document.head.appendChild(s);
        });
    }

    async function loadFirebase() {
        if (firebaseReady) return true;

        try {
            // Cargar Firebase SDK si no esta presente
            if (typeof firebase === 'undefined') {
                await loadScript('https://www.gstatic.com/firebasejs/10.12.2/firebase-app-compat.js');
                await loadScript('https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore-compat.js');
            }

            // Inicializar Firebase
            if (!firebase.apps.length) {
                firebase.initializeApp(FIREBASE_CONFIG);
            }
            db = firebase.firestore();
            firebaseReady = true;
            return true;
        } catch (e) {
            console.error('[IES-SSO] Error cargando Firebase:', e);
            return false;
        }
    }

    // ============================================================
    //  VALIDACION DE SESION
    // ============================================================
    async function validateToken(token) {
        if (!token || !firebaseReady) return null;

        try {
            const doc = await db.collection(SSO_COLLECTION).doc(token).get();
            if (!doc.exists) {
                console.warn('[IES-SSO] Token no encontrado en Firestore');
                return null;
            }

            const session = doc.data();

            // Verificar expiracion
            const now = new Date();
            const expires = session.expiresAt?.toDate
                ? session.expiresAt.toDate()
                : new Date(session.expiresAt);

            if (now > expires) {
                console.warn('[IES-SSO] Sesion expirada');
                return null;
            }

            return session;
        } catch (e) {
            console.error('[IES-SSO] Error validando token:', e);
            return null;
        }
    }

    // ============================================================
    //  INICIALIZACION
    // ============================================================
    async function init() {
        if (initStarted) return;
        initStarted = true;

        console.log('[IES-SSO] Inicializando...');

        // 1. Cargar Firebase
        const fbOk = await loadFirebase();
        if (!fbOk) {
            console.warn('[IES-SSO] No se pudo conectar a Firebase. SSO desactivado.');
            _finishInit(null);
            return;
        }

        // 2. Buscar token SSO en la URL
        const params = new URLSearchParams(window.location.search);
        const ssoToken = params.get('sso_token');

        if (ssoToken) {
            console.log('[IES-SSO] Token SSO detectado en la URL');

            const session = await validateToken(ssoToken);

            if (session) {
                console.log('[IES-SSO] Sesion valida:', session.displayName, '- Perfil:', session.profileName);

                // Guardar sesion localmente
                localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify({
                    token: ssoToken,
                    username: session.username,
                    displayName: session.displayName,
                    profileName: session.profileName,
                    isAdmin: session.isAdmin,
                    allowedApps: session.allowedAppNames || [],
                    allowedAppIds: session.allowedApps || []
                }));

                // Limpiar el token de la URL
                try {
                    const cleanUrl = new URL(window.location);
                    cleanUrl.searchParams.delete('sso_token');
                    window.history.replaceState({}, document.title, cleanUrl.toString());
                } catch(e) { /* ignore */ }

                _applySession(session);
                _finishInit(session);
                return;
            } else {
                console.warn('[IES-SSO] Token invalido o expirado');
                localStorage.removeItem(LOCAL_STORAGE_KEY);
            }
        }

        // 3. Si no hay token en URL, buscar sesion guardada localmente
        const savedSession = localStorage.getItem(LOCAL_STORAGE_KEY);
        if (savedSession) {
            try {
                const saved = JSON.parse(savedSession);

                // Re-validar el token contra Firestore por si ha expirado
                if (saved.token) {
                    const session = await validateToken(saved.token);
                    if (session) {
                        console.log('[IES-SSO] Sesion local revalidada:', session.displayName);
                        // Actualizar datos guardados
                        localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify({
                            token: saved.token,
                            username: session.username,
                            displayName: session.displayName,
                            profileName: session.profileName,
                            isAdmin: session.isAdmin,
                            allowedApps: session.allowedAppNames || [],
                            allowedAppIds: session.allowedApps || []
                        }));
                        _applySession(session);
                        _finishInit(session);
                        return;
                    }
                }

                // Token expirado o invalido
                console.warn('[IES-SSO] Sesion local expirada');
                localStorage.removeItem(LOCAL_STORAGE_KEY);
            } catch(e) {
                localStorage.removeItem(LOCAL_STORAGE_KEY);
            }
        }

        // 4. No hay sesion SSO
        console.log('[IES-SSO] No hay sesion SSO. Acceso independiente.');
        _finishInit(null);
    }

    function _applySession(session) {
        if (!session) return;

        const sso = window.IES_SSO;
        sso.user = {
            uid: session.userId,
            username: session.username,
            displayName: session.displayName,
            profileName: session.profileName,
            isAdmin: session.isAdmin || false
        };
        sso.profileName = session.profileName;
        sso.role = roleMap[session.profileName] || "viewer";
        sso.allowedApps = session.allowedAppNames || [];
        sso.allowedAppIds = session.allowedApps || [];
        sso.isFromGestor = true;

        // Aplicar permisos y rellenar campos
        sso._applyPermissions();
        sso._fillFields();
    }

    function _finishInit(session) {
        const sso = window.IES_SSO;
        sso.ready = true;

        // Disparar evento
        document.dispatchEvent(new CustomEvent('ies-sso-ready', {
            detail: { user: sso.user, profileName: sso.profileName, role: sso.role }
        }));

        // Ejecutar callbacks pendientes
        onReadyCallbacks.forEach(cb => {
            try { cb(sso.user); } catch(e) { console.error('[IES-SSO] Error en callback onReady:', e); }
        });
        onReadyCallbacks = [];

        console.log('[IES-SSO] Listo. Rol:', sso.role, '| Perfil:', sso.profileName || 'Sin sesion');
    }

    // ============================================================
    //  INICIO AUTOMATICO
    // ============================================================
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

})();
