// Panda Test design weaknesses - FIXED example (Go). Made up for testing Falcon Scan; every value is fake.
package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

var loginLimit = rate.NewLimiter(rate.Every(12*time.Second), 5)

func login(w http.ResponseWriter, r *http.Request) {
	if !loginLimit.Allow() {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": r.FormValue("user"), "exp": time.Now().Add(15 * time.Minute).Unix()})
	signed, err := token.SignedString(key)
	if err != nil {
		log.Printf("signing failed: %v", err)
		http.Error(w, "Something went wrong", http.StatusInternalServerError)
		return
	}
	w.Write([]byte(signed))
}

func avatar(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2_000_000)
	file, header, err := r.FormFile("avatar")
	if err != nil || header.Header.Get("Content-Type") != "image/png" {
		http.Error(w, "not allowed", http.StatusBadRequest)
		return
	}
	out, _ := os.Create("/srv/uploads/avatar.png")
	io.Copy(out, file)
}

func main() {
	http.HandleFunc("/login", login)
	http.ListenAndServe(":8080", nil)
}
