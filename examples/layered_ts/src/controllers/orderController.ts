import { UserRepository } from "../repositories/userRepository";

export function listOrders() {
  return new UserRepository().find();
}
