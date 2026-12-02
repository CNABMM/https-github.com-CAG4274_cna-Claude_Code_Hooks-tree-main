// Email notifications (FR-11, FR-15, FR-19). Emails never contain vulnerability details; hostnames are never included (OI-08).
import nodemailer from 'nodemailer';
import { cfg } from './config.js';
import { run } from './db.js';
import { now } from './util.js';
import { allowHost } from './egress.js';

let transport;
if (cfg.smtp.host) {
  allowHost(cfg.smtp.host);
  transport = nodemailer.createTransport({ host: cfg.smtp.host, port: cfg.smtp.port, secure: cfg.smtp.secure, requireTLS: !cfg.smtp.secure && cfg.production, auth: cfg.smtp.user ? { user: cfg.smtp.user, pass: cfg.smtp.pass } : undefined, tls: { minVersion: 'TLSv1.2' } });
}

export async function sendMail(to, subject, text) {
  if (!to) return;
  const ins = run('INSERT INTO outbox(ts,to_addr,subject,body,status) VALUES(?,?,?,?,?)', now(), to, subject, text, transport ? 'queued' : 'logged-only');
  if (!transport) { if (!cfg.production) console.log(`[mail] to=${to} subject="${subject}"`); return; }
  try {
    await transport.sendMail({ from: cfg.smtp.from, to, subject, text });
    run("UPDATE outbox SET status = 'sent' WHERE id = ?", ins.lastInsertRowid);
  } catch (e) { run("UPDATE outbox SET status = 'error', error = ? WHERE id = ?", String(e.message).slice(0, 300), ins.lastInsertRowid); }
}

const link = (jobId) => `${cfg.baseUrl}/#/jobs/${jobId}`;
const short = (id) => id.slice(0, 8);

export const mail = {
  waiting: (job, mins) => sendMail(job.requester_email, `Scan ${short(job.id)} is still queued`,
    `Your validation scan job ${job.id} has been waiting ${mins} minutes because scanning capacity is busy.\nIt will start automatically and you will be notified again then.\n\nTrack it: ${link(job.id)}\n`),
  started: (job) => sendMail(job.requester_email, `Scan ${short(job.id)} has started`,
    `Your validation scan job ${job.id} has started.\n\nTrack it: ${link(job.id)}\n`),
  completed: (job, counts) => sendMail(job.requester_email, `Scan ${short(job.id)} completed`,
    `Your validation scan job ${job.id} has completed.\n\nStatus: Completed\nFixed: ${counts.fixed}\nStill open: ${counts.still_open}\nNot affected: ${counts.not_affected}\nNot assessed: ${counts.not_assessed}\n\nView the report (sign-in required): ${link(job.id)}\n`),
  failed: (job, why) => sendMail(job.requester_email, `Scan ${short(job.id)} failed`,
    `Your validation scan job ${job.id} did not complete.\n\nStatus: ${job.status}\nReason: ${why}\n\nScans are not retried automatically. You can submit a new request.\n\nDetails: ${link(job.id)}\n`),
  expired: (job) => sendMail(job.requester_email, `Scan ${short(job.id)} expired`,
    `Your validation scan job ${job.id} waited in the queue too long and expired. Please submit it again.\n`),
  adminAlert: (subject, text) => sendMail(cfg.adminAlertEmail, `[VVS] ${subject}`, text),
};
