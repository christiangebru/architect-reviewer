import { UserRepository } from "../repositories/userRepository";

export function getUser() {
  return new UserRepository().find();
}
