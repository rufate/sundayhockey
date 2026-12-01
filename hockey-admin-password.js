'use strict';
const crypto = require('crypto');

class HockeyAdminPassword {
    constructor(password, secret) {
        this.password = String(password || '').trim();
        this.version = crypto.createHmac('sha256', secret)
            .update('admin-password:' + this.password)
            .digest().readUIntBE(0, 6);
    }

    isConfigured() {
        return this.password.length > 0;
    }

    verify(password) {
        if (!this.isConfigured() || typeof password !== 'string') return false;
        const a = Buffer.from(password.trim());
        const b = Buffer.from(this.password);
        return a.length === b.length && crypto.timingSafeEqual(a, b);
    }
}

module.exports = { HockeyAdminPassword };
