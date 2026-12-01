'use strict';
const crypto = require('crypto');

class HockeyAuthSecurity {
    fail(req, res) {
        return res.status(401).json({
            success: false,
            error: 'Incorrect password.'
        });
    }

    success() {}

    validRolePassword(role, password, expected) {
        if (typeof password !== 'string' || !expected) return false;
        const a = Buffer.from(password.trim());
        const b = Buffer.from(String(expected).trim());
        return b.length > 0 &&
            a.length === b.length &&
            crypto.timingSafeEqual(a, b);
    }

    roleVersion(role) {
        const password = role === 'goalie'
            ? process.env.GOALIE_PASSWORD
            : process.env.COLLECTOR_PASSWORD;

        const secret = process.env.ADMIN_TOKEN_SECRET;
        if (!secret) throw new Error('ADMIN_TOKEN_SECRET is required');

        return crypto.createHmac('sha256', secret)
            .update(role + ':' + String(password || '').trim())
            .digest().readUIntBE(0, 6);
    }
}

module.exports = { HockeyAuthSecurity };
