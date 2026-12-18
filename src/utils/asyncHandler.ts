import { NextFunction, Request, RequestHandler, Response } from "express";

// Express 4 does not catch errors thrown inside async functions.
// This wrapper forwards them to our central error middleware.
export const asyncHandler =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<unknown>): RequestHandler =>
  (req, res, next) => {
    fn(req, res, next).catch(next);
  };
