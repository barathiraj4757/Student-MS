// First-run data: one admin with a random one-time password, example courses and students.
import { hashPassword, generateTempPassword } from './security.js';

export function buildSeed() {
  const tempPassword = generateTempPassword();
  const now = new Date().toISOString();

  const users = [{
    id: 1, email: 'admin@college.edu', name: 'Administrator', role: 'admin', active: true,
    passwordHash: hashPassword(tempPassword), mustChangePassword: true,
    failedLogins: 0, lockedUntil: 0, createdAt: now, passwordChangedAt: null, lastLoginAt: null
  }];

  const courses = [
    { id: 1, code: 'BCA', name: 'Bachelor of Computer Applications', dept: 'Computer Science', years: 3, seats: 60, fee: 85000 },
    { id: 2, code: 'BSC-CS', name: 'B.Sc. Computer Science', dept: 'Computer Science', years: 3, seats: 50, fee: 72000 },
    { id: 3, code: 'BCOM', name: 'Bachelor of Commerce', dept: 'Commerce', years: 3, seats: 80, fee: 55000 },
    { id: 4, code: 'BBA', name: 'Bachelor of Business Administration', dept: 'Management', years: 3, seats: 60, fee: 90000 },
    { id: 5, code: 'BTECH-ME', name: 'B.Tech Mechanical Engineering', dept: 'Engineering', years: 4, seats: 40, fee: 135000 },
    { id: 6, code: 'BA-ENG', name: 'B.A. English Literature', dept: 'Humanities', years: 3, seats: 45, fee: 40000 }
  ];

  // Example students (fictional).
  const first = ['Aarav','Diya','Rohan','Ananya','Vihaan','Isha','Kabir','Meera','Arjun','Saanvi','Aditya','Priya','Rahul','Sneha','Karthik','Neha','Yash','Pooja','Siddharth','Kavya','Nikhil','Riya','Varun','Tanvi','Harsh','Lakshmi','Manav','Aisha','Dev','Shreya'];
  const last = ['Sharma','Iyer','Patel','Reddy','Nair','Gupta','Singh','Menon','Rao','Das','Kulkarni','Joshi','Verma','Pillai','Bose'];
  const cities = ['Pune','Chennai','Bengaluru','Hyderabad','Kochi','Mumbai','Delhi','Jaipur','Kolkata','Ahmedabad'];
  const statuses = ['Active','Active','Active','Active','Active','Active','Inactive','Graduated','Suspended'];
  let r = 7;
  const rnd = n => { r = (r * 9301 + 49297) % 233280; return Math.floor(r / 233280 * n); };
  const students = first.map((f, i) => {
    const l = last[rnd(last.length)], c = courses[rnd(courses.length)], year = 1 + rnd(c.years);
    return {
      id: i + 1,
      roll: `${c.code.split('-')[0]}${String(2026 - year + 1).slice(2)}${i + 101}`,
      name: `${f} ${l}`,
      email: `${f.toLowerCase()}.${l.toLowerCase()}@student.college.edu`,
      phone: `9${String(800000000 + rnd(199999999)).padStart(9, '0')}`,
      dob: `${2002 + rnd(5)}-${String(1 + rnd(12)).padStart(2, '0')}-${String(1 + rnd(28)).padStart(2, '0')}`,
      gender: i % 2 ? 'Female' : 'Male',
      courseId: c.id, year,
      status: statuses[rnd(statuses.length)],
      gpa: Number((6 + rnd(40) / 10).toFixed(1)),
      address: `${10 + rnd(200)}, ${['MG Road','Park Street','Lake View','Station Road','Gandhi Nagar'][rnd(5)]}, ${cities[rnd(cities.length)]}`,
      guardian: `${['Rajesh','Suresh','Anil','Sunita','Lata','Vijay'][rnd(6)]} ${l}`,
      enrolled: new Date(Date.UTC(2026, rnd(11), 1 + rnd(27))).toISOString().slice(0, 10),
      createdAt: now, updatedAt: now, createdBy: null, updatedBy: null
    };
  });

  return { tempPassword, users, courses, students, settings: { college: 'Sunrise College of Arts & Science', academicYear: '2026-27' } };
}
