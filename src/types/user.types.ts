
// A full row as stored in the users_info table.
export interface UserRow {
  id: string;
  first_name: string;
  last_name: string;
  hash: string;
  phone_number: string | null;
  email: string;
  date: string | null;
  role: "admin" | "user";
}

// What we are allowed to send back to clients (NO hash).
export type SafeUser = Omit<UserRow, "hash">;

// Body expected when registering a user.
export interface CreateUserBody {
  first_name: string;
  last_name: string;
  password: string;
  email: string;
  phone_number?: string;
  date?: string;
  role?: "admin" | "user";
}

// Body accepted when updating a user. Every field is optional.
export type UpdateUserBody = Partial<CreateUserBody>;
