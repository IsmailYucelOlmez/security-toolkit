"use server";
import DOMPurify from "dompurify";
import { auth } from "./auth";
import { db } from "./db";

// ruleid: next-server-action-without-auth
export async function deleteUser(id: string) {
  await db.user.delete({ where: { id } });
}

// ok: next-server-action-without-auth
export async function renameUser(id: string, name: string) {
  const session = await auth();
  if (!session) throw new Error("yetkisiz");
  await db.user.update({ where: { id }, data: { name } });
}

// ok: next-server-action-without-auth
export async function deleteOwnPost(id: string) {
  const user = await getCurrentUser();
  await db.post.delete({ where: { id, ownerId: user.id } });
}

// ruleid: next-server-action-without-auth
export async function logoutEveryone() {
  await db.session.deleteMany({});
}

// ok: next-server-action-without-auth
export async function banUser(id: string) {
  if (!(await isAdmin())) throw new Error("yetkisiz");
  await db.user.update({ where: { id }, data: { banned: true } });
}

// ok: next-server-action-without-auth
export async function POST(request: Request) {
  return Response.json({ ok: true });
}

export function JsonLd({ data }: { data: object }) {
  // ok: react-dangerously-set-inner-html
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />;
}

export function Comment({ html }: { html: string }) {
  // ruleid: react-dangerously-set-inner-html
  return <div className="yorum" dangerouslySetInnerHTML={{ __html: html }} />;
}

export function SafeComment({ html }: { html: string }) {
  // ok: react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function Static() {
  // ok: react-dangerously-set-inner-html
  return <span dangerouslySetInnerHTML={{ __html: "<b>sabit</b>" }}></span>;
}
