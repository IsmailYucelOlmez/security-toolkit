import { Controller, Delete, Get, Param, Patch, Post, UseGuards } from "@nestjs/common";
import { Auth } from "./auth.decorator";
import { AuthGuard } from "@nestjs/passport";
import { NextRequest, NextResponse } from "next/server";

@Controller("users")
export class UsersController {
  // ruleid: nestjs-mutation-without-guard
  @Delete(":id")
  remove(@Param("id") id: string) {
    return id;
  }

  // ok: nestjs-mutation-without-guard
  @UseGuards(AuthGuard("jwt"))
  @Post()
  create() {
    return "ok";
  }

  // ok: nestjs-mutation-without-guard
  @Auth("admin")
  @Patch(":id")
  update(@Param("id") id: string) {
    return id;
  }

  // ok: nestjs-mutation-without-guard
  @Get()
  list() {
    return [];
  }
}

@UseGuards(AuthGuard("jwt"))
@Controller("admin")
export class AdminController {
  // ok: nestjs-mutation-without-guard
  @Delete(":id")
  remove(@Param("id") id: string) {
    return id;
  }
}

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get("u");
  // ruleid: node-ssrf-user-controlled-url
  const upstream = await fetch(target);
  // ok: node-ssrf-user-controlled-url
  const fixed = await fetch("https://api.ornek.test/health");
  return NextResponse.json([await upstream.json(), await fixed.json()]);
}

export async function bootstrap(app: any) {
  // ruleid: node-cors-credentials-any-origin
  app.enableCors({ origin: true, credentials: true });
  // ok: node-cors-credentials-any-origin
  app.enableCors({ origin: ["https://ornek.test"], credentials: true });
}
