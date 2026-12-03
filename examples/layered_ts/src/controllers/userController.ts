import { getUser } from "../services/userService";

export function getUserHttp() {
  return getUser();
}
