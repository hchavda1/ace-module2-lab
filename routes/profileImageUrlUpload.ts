/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string, allowLoopback = false): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [p0, p1] = parts
    // 127.0.0.0/8 (loopback)
    if (p0 === 127) {
      return !allowLoopback
    }
    // 10.0.0.0/8 (private)
    if (p0 === 10) return true
    // 172.16.0.0/12 (private)
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
    // 192.168.0.0/16 (private)
    if (p0 === 192 && p1 === 168) return true
    // 169.254.0.0/16 (link-local)
    if (p0 === 169 && p1 === 254) return true
    // 0.0.0.0/8 (current network)
    if (p0 === 0) return true
    // 224.0.0.0/4 (multicast)
    if (p0 >= 224 && p0 <= 239) return true
    // 255.255.255.255 (broadcast)
    if (p0 === 255) return true
    // 100.64.0.0/10 (carrier-grade NAT)
    if (p0 === 100 && p1 >= 64 && p1 <= 127) return true

    return false
  } else if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase().trim().replace(/^\[|\]$/g, '')
    // loopback ::1
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1' || /^0*1$/.test(normalized.replace(/:/g, ''))) {
      return !allowLoopback
    }
    // unique local address fc00::/7
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
    // link-local fe80::/10
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true
    // unspecified/any address ::
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0' || normalized.replace(/:/g, '') === '') return true

    return false
  }
  return true
}

const dnsLookup = (hostname: string): Promise<string[]> => {
  return new Promise((resolve) => {
    dns.lookup(hostname, { all: true }, (err, addresses) => {
      if (err || !addresses) {
        resolve([])
      } else {
        const ips = Array.isArray(addresses)
          ? addresses.map((addr) => addr.address)
          : [addresses.address]
        resolve(ips)
      }
    })
  })
}

async function isSafeUrl (urlStr: string, allowLoopback = false): Promise<boolean> {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '')
    if (!hostname) {
      return false
    }

    if (net.isIP(hostname)) {
      if (isPrivateIp(hostname, allowLoopback)) {
        return false
      }
    } else {
      const normalizedHost = hostname.toLowerCase().trim()
      if (
        normalizedHost === 'localhost' ||
        normalizedHost.endsWith('.local') ||
        normalizedHost.endsWith('.internal') ||
        !normalizedHost.includes('.')
      ) {
        return !allowLoopback
      }

      const ips = await dnsLookup(hostname)
      if (ips.length === 0) {
        return false
      }

      for (const ip of ips) {
        if (isPrivateIp(ip, allowLoopback)) {
          return false
        }
      }
    }

    return true
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        const isTestEnv = process.env.NODE_ENV === 'test' || process.env.NODE_ENV === 'testing'
        if (!(await isSafeUrl(url, isTestEnv))) {
          next(new Error('Blocked unsafe/invalid URL'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
