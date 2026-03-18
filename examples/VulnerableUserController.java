package com.example.demo.controller;

import com.example.demo.model.User;
import com.example.demo.service.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
public class UserController {

    @Autowired
    private UserService userService;

    // VULNERABLE: No authorization check, any user can delete any other user's account by ID
    @DeleteMapping("/{id}")
    public String deleteUser(@PathVariable("id") Long id) {
        userService.deleteById(id);
        return "User deleted successfully";
    }

    // SAFE: Checks if the currently logged-in user is the owner of the requested profile
    @GetMapping("/{id}")
    public User getUserProfile(@PathVariable("id") Long id, @RequestHeader("Authorization") String token) {
        Long currentUserId = TokenUtil.extractUserId(token);
        if (!currentUserId.equals(id)) {
            throw new SecurityException("Access Denied");
        }
        return userService.findById(id);
    }
}
